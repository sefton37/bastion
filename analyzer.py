#!/usr/bin/env python3
"""
analyzer.py — Bastion LLM analysis module.

Loads the constitution system prompt from the Bastion constitution.md,
computes the prompt_template_version at runtime via git hash-object,
and calls local Ollama (127.0.0.1:11434) to analyze port-map events.

PRIME DIRECTIVE (Article II of the Bastion Constitution):
  Report only what the evidence supports. Inventing a threat is as
  harmful as missing one. A plausible story is not a finding.

HARD CONSTRAINTS (DOD-40, DOD-42):
  - This module is ADVISE-ONLY. No remediation. No system mutation.
  - No system-mutation calls (network-blocking, service-stopping, or remediation).
  - Only subprocess.check_output is used (for git hash-object, a read-only op).
  - Ollama is called at 127.0.0.1:11434 (local only, never cloud providers).

DOD-30: def analyze_events
DOD-31: constitution.md contains PRIME DIRECTIVE
DOD-32: prompt_template_version computed at runtime via git hash-object
DOD-33: model_tag stored in every finding row
DOD-34: all 7 output fields stored in every finding row
DOD-35: zero cloud-LLM provider references in non-comment lines
DOD-36: 127.0.0.1:11434 referenced for Ollama calls
DOD-40: no banned subprocess patterns
DOD-41: 'PRIME DIRECTIVE' in this file's source text (see above + assertion below)
DOD-42: no action/execute/remediate/run_command keys in output
"""

import json
import logging
import sqlite3
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import os
from pathlib import Path

import collector
import provenance

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Spec #307 (trust engine Phase 4: causal enrichment of the residue) —
# bounding constants for the ai_activity actor-chain query. BOTH caps are
# hard (Spec #307 "fail-safe / bounded"): _ACTOR_CHAIN_LOOKBACK_ROWS bounds
# how many preceding ai_activity rows the query even scans (an
# ORDER BY id DESC LIMIT, so the scan window never grows with table size);
# _ACTOR_CHAIN_MAX_EVENTS bounds how many (post session-filter) are returned
# to a caller.
# ---------------------------------------------------------------------------
_ACTOR_CHAIN_MAX_EVENTS = 10
_ACTOR_CHAIN_LOOKBACK_ROWS = 200

# ---------------------------------------------------------------------------
# Constitution path — source of PRIME DIRECTIVE and system prompt
# ---------------------------------------------------------------------------
_CONSTITUTION_PATH = Path(
    os.environ.get("BASTION_CONSTITUTION_PATH", "./constitution.md")
)

# Default Ollama endpoint — local only (DOD-36)
_OLLAMA_URL = os.environ.get("BASTION_OLLAMA_URL", "http://127.0.0.1:11434")

# ---------------------------------------------------------------------------
# Loopback URL enforcement — DOD-46 / Article X (inside the boundary)
# The Ollama URL MUST resolve to 127.0.0.1 or localhost. Any other host
# raises ValueError at startup time, refusing to call a remote endpoint.
# This defends the local-only invariant against a runtime env override.
# ---------------------------------------------------------------------------
_ALLOWED_OLLAMA_HOSTS = {"127.0.0.1", "localhost"}


def _validate_ollama_url(url: str) -> str:
    """Validate that the Ollama URL resolves to a loopback host.

    Args:
        url: the resolved Ollama base URL (from BASTION_OLLAMA_URL or default)

    Returns:
        url unchanged if valid

    Raises:
        ValueError: if the host is not 127.0.0.1 or localhost (DOD-46)
    """
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
    except Exception as exc:
        raise ValueError(f"Ollama URL is unparseable: {url!r}. Error: {exc}") from exc

    if host not in _ALLOWED_OLLAMA_HOSTS:
        raise ValueError(
            f"BASTION_OLLAMA_URL host {host!r} is not a loopback address. "
            f"Bastion is local-only (Article X of the Constitution). "
            f"Allowed hosts: {_ALLOWED_OLLAMA_HOSTS}. "
            f"Refusing to call non-local Ollama endpoint: {url!r}"
        )
    return url


# Validate at module import time — raises ValueError if env override is non-local
_OLLAMA_URL = _validate_ollama_url(_OLLAMA_URL)
_OLLAMA_CHAT_URL = f"{_OLLAMA_URL}/api/chat"

# Default model — small, already pulled (DOD plan: qwen3:4b)
_DEFAULT_MODEL = os.environ.get("BASTION_OLLAMA_MODEL", "qwen3:4b")

# ---------------------------------------------------------------------------
# CPU-fallback / GPU-coexistence (Spec #286, part 1a).
#
# decoherence-imagegen's SDXL server can pin ~13.3GB of VRAM idle, which
# CUDA-OOM-wedges the analyzer if it also tries to run on GPU. Default the
# analyzer to CPU (num_gpu=0) so it never contends for VRAM; an operator who
# wants GPU inference back (e.g. once SDXL idle-unload is deployed) can opt
# back in via BASTION_OLLAMA_NUM_GPU.
# ---------------------------------------------------------------------------
BASTION_OLLAMA_NUM_GPU = int(os.environ.get("BASTION_OLLAMA_NUM_GPU", "0"))

# ---------------------------------------------------------------------------
# Bounded retry/backoff around the Ollama call (Spec #286, part 1b-iv).
#
# A transient Ollama/GPU outage must not permanently drop a finding (the
# defect that poisoned findings 3881-3888). Retry a small, bounded number of
# times with a short backoff between attempts -- must stay well under the
# daemon's 120s analyze-cycle budget (_ANALYZE_INTERVAL_SECONDS in daemon.py),
# never open-ended.
# ---------------------------------------------------------------------------
_OLLAMA_MAX_ATTEMPTS = 3
_OLLAMA_RETRY_BACKOFF_SECONDS = 2

# Archive DB path for storing findings
_BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
_ARCHIVE_DB = _BASE_DIR / "bastion-archive.db"

# The 7 required output field names (DOD-34)
_OUTPUT_FIELDS = (
    "observation",
    "evidence",
    "basis",
    "confidence",
    "severity",
    "matches_baseline",
    "recommendation",
)

# Default values for each output field (used when parsing fails)
_OUTPUT_DEFAULTS = {
    "observation": "Insufficient data to form an observation",
    "evidence": "[]",
    "basis": "SPECULATED",
    "confidence": 0.0,
    "severity": "none",
    "matches_baseline": "unknown",
    "recommendation": "needs human review",
}

# JSON Schema for Ollama structured output (DOD-34 — all 7 fields constrained).
# Passing this as the `format` parameter to /api/chat forces Ollama to return
# a JSON object matching this schema in message.content, bypassing free-form
# markdown and thinking-model preamble (qwen3:4b thinking tokens are suppressed
# when a format schema is active).
_STRUCTURED_OUTPUT_FORMAT = {
    "type": "object",
    "properties": {
        "observation": {
            "type": "string",
            "description": (
                "One sentence describing what is noteworthy about these events. "
                "Must cite specific artifacts (ports, PIDs, IPs) observed in the data."
            ),
        },
        "evidence": {
            "type": "string",
            "description": (
                "Concrete artifacts from the input that support the observation. "
                "Include specific port numbers, PIDs, IP addresses, and protocols seen."
            ),
        },
        "basis": {
            "type": "string",
            "enum": ["OBSERVED", "INFERRED", "SPECULATED"],
            "description": (
                "OBSERVED = directly visible in the data; "
                "INFERRED = logical conclusion from data; "
                "SPECULATED = assumption beyond what data shows."
            ),
        },
        "confidence": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
            "description": "Confidence in the finding, 0.0 (none) to 1.0 (certain).",
        },
        "severity": {
            "type": "string",
            "enum": ["none", "low", "medium", "high", "critical"],
            "description": "Security severity of the finding.",
        },
        "matches_baseline": {
            "type": "string",
            "enum": ["yes", "no", "unknown"],
            "description": (
                "Whether the observed state matches the expected baseline. "
                "'yes' = expected; 'no' = anomalous; 'unknown' = no baseline available."
            ),
        },
        "recommendation": {
            "type": "string",
            "description": (
                "Advisory text only. Do not include commands to execute or system mutations. "
                "PRIME DIRECTIVE: advise only, never act."
            ),
        },
    },
    "required": [
        "observation",
        "evidence",
        "basis",
        "confidence",
        "severity",
        "matches_baseline",
        "recommendation",
    ],
}


def _port_listener_provenance_suppressed(entry: dict, docker_snapshot: list[dict]) -> bool:
    """Spec #302 — port pillar provenance suppression gate.

    True iff this port_map_collector diff entry resolves to an authorized
    provenance tier (sudo_installed / operator_authorized) AND is not notably
    exposed (composition with Spec #295 — DOD-19: an authorized-but-exposed
    listener, exposure in internet/lan, still surfaces).

    FAILS OPEN (DOD-23): if resolve_provenance raises, returns False (keep
    the artifact) rather than suppress on a broken resolver.
    """
    try:
        tier = provenance.resolve_provenance(
            port=entry.get("port"),
            proto=entry.get("proto") or "tcp",
            bind_ip=entry.get("ip"),
            docker_snapshot=docker_snapshot,
        )
    except Exception as exc:
        logger.warning(
            "build_analyze_payload: resolve_provenance raised for port artifact "
            "%r; failing open (keeping artifact): %s", entry, exc,
        )
        return False

    if tier not in ("sudo_installed", "operator_authorized"):
        return False

    # Spec #295 composition: authorized but internet/lan-exposed still surfaces.
    return entry.get("exposure") not in ("internet", "lan")


def _ai_activity_provenance_suppressed(data: dict, verify_cache: dict | None = None) -> bool:
    """Spec #302 — AI-activity pillar provenance suppression gate.

    AI-activity has no exposure axis (unlike the port pillar): an authorized
    target is suppressed unconditionally. Resolves via the event's
    target_value (when target_type=='file_path') or its cwd (for bash/
    subagent/mcp/url/other target types) — a single resolution axis (DOD-21,
    the Spec #302 flagged design decision to resolve via path/cwd only, not
    literal network-target parsing).

    `verify_cache` (Spec #306, trust engine Phase 3) is threaded straight
    through to `resolve_provenance` so its per-package `dpkg --verify`
    memoization spans every artifact in one `build_analyze_payload`
    invocation (mirrors how `docker_snapshot` is threaded through the port
    pillar's suppression gate).

    NOTE (Spec #306 DOD-26): the tuple below MUST stay exactly
    `("sudo_installed", "operator_authorized")` — the new "integrity_broken"
    tier is deliberately NOT a member, so a tampered-but-once-trusted binary
    surfaces instead of being suppressed like a plain sudo_installed artifact.

    FAILS OPEN (DOD-23): if resolve_provenance raises, returns False (keep
    the artifact).
    """
    target_type = data.get("target_type")
    artifact_path = data.get("target_value") if target_type == "file_path" else data.get("cwd")
    if not artifact_path:
        return False

    try:
        tier = provenance.resolve_provenance(path=artifact_path, verify_cache=verify_cache)
    except Exception as exc:
        logger.warning(
            "build_analyze_payload: resolve_provenance raised for ai_activity "
            "artifact (path=%r); failing open (keeping artifact): %s",
            artifact_path, exc,
        )
        return False

    return tier in ("sudo_installed", "operator_authorized")


# ---------------------------------------------------------------------------
# Spec #307 (trust engine Phase 4: causal enrichment of the residue).
#
# Everything below runs ONLY on the post-suppression residue (what
# _port_listener_provenance_suppressed / _ai_activity_provenance_suppressed
# already let through) — it never changes what surfaces, it decorates it.
# ---------------------------------------------------------------------------

# Tools whose target_value is a filesystem PATH (not a secret-bearing string).
# A path is safe to show (DOD-32 pins Read passthrough); every other non-Bash
# tool is redacted, because URLs/queries/mcp-args/subagent-prompts can carry a
# secret in their raw target (Spec #307 post-audit fix — a WebFetch URL with a
# ?token= must never reach the enrichment payload or the LLM facts).
_SAFE_PATH_TOOLS = frozenset(
    {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep", "LS"}
)


def _redact_bash_target(tool_name: str, target_value: str, target_type: str | None = None) -> str:
    """Drop secret-bearing target content before it reaches the enrichment payload.

    Mirrors authtap.py's `_parse_sudo_line` redaction discipline (never raw
    args/URLs/queries — even though the CURRENT single-artifact rendering shows
    the full command text for the artifact ITSELF, unchanged/out of scope):

      - Bash (tool_name == "Bash" or target_type == "bash"), command starts
        with "sudo": keep TWO tokens ("sudo <program>").
      - Bash, anything else: keep the FIRST whitespace token (the program name).
      - a filesystem-path tool (target_type == "file_path", or — when no
        target_type is supplied — tool_name in `_SAFE_PATH_TOOLS`): the
        `target_value` is a path and is returned UNCHANGED.
      - any OTHER tool (WebFetch/WebSearch URLs, mcp args, unknown): the raw
        target may carry a secret (a ?token=, a query string) and is DROPPED
        ("") — only the tool NAME conveys the causal step.

    Never raises: a non-string/empty target_value resolves to "".

    DOD-32 pins the Bash + Read-path cases exactly.
    """
    if tool_name != "Bash" and target_type != "bash":
        if target_type == "file_path" or (target_type is None and tool_name in _SAFE_PATH_TOOLS):
            return target_value
        return ""

    try:
        tokens = str(target_value).split()
    except Exception:
        return ""

    if not tokens:
        return ""

    if tokens[0] == "sudo" and len(tokens) >= 2:
        return f"{tokens[0]} {tokens[1]}"

    return tokens[0]


def _get_actor_chain(db_path, session_id: str, before_id: int) -> list[dict]:
    """Bounded, capped query over the `events` table's ai_activity rows for
    the SHORT preceding sequence of actions by the SAME session — the
    causal context Spec #307 attaches to an ai_activity residual artifact.

    Returns the parsed `data` JSON blobs (unredacted — redaction is the
    CALLER's job via `_redact_bash_target`, keeping resolution and
    safety-filtering as separate steps) for rows that are:
      - source == 'ai_activity'
      - strictly BEFORE `before_id` (id < before_id)
      - the SAME session_id (matched inside the parsed data blob — session_id
        is not a separate DB column, per ai_collector.py's event shape)
    in chronological (ascending id) order.

    Bounded two ways (never an unbounded table scan or an unbounded result):
      - _ACTOR_CHAIN_LOOKBACK_ROWS caps how many preceding ai_activity rows
        are even fetched (ORDER BY id DESC LIMIT — a fixed scan window
        regardless of table size).
      - _ACTOR_CHAIN_MAX_EVENTS caps how many of those (after the
        session_id filter) are returned.

    NEVER RAISES: any DB/parsing error resolves to [] — this is advisory
    enrichment, never a gate that can break the pipeline it decorates.
    """
    try:
        conn = sqlite3.connect(str(db_path))
        rows = conn.execute(
            "SELECT id, data FROM events WHERE source = 'ai_activity' AND id < ? "
            "ORDER BY id DESC LIMIT ?",
            (before_id, _ACTOR_CHAIN_LOOKBACK_ROWS),
        ).fetchall()
        conn.close()
    except Exception as exc:
        logger.warning("_get_actor_chain: query failed for session_id=%r: %s", session_id, exc)
        return []

    matched: list[dict] = []
    for _row_id, data_str in rows:
        if len(matched) >= _ACTOR_CHAIN_MAX_EVENTS:
            break
        try:
            data = json.loads(data_str)
        except (json.JSONDecodeError, ValueError, TypeError):
            continue
        if not isinstance(data, dict) or data.get("session_id") != session_id:
            continue
        matched.append(data)

    matched.reverse()  # rows were fetched newest-first; return chronological
    return matched


def _format_actor_chain(chain: list[dict]) -> str:
    """Render a `_get_actor_chain` result as a short, human-readable, Bash-
    arg-redacted string for the LLM prompt (Spec #307)."""
    if not chain:
        return "(no preceding same-session actions)"
    parts = []
    for entry in chain:
        tool_name = entry.get("tool_name", "unknown")
        target = _redact_bash_target(
            tool_name, entry.get("target_value", ""), entry.get("target_type")
        )
        parts.append(f"{tool_name}:{target}" if target else tool_name)
    return " -> ".join(parts)


def _format_process_lineage(lineage) -> str:
    """Render a `provenance.port_listener_lineage` result as a short,
    human-readable string for the LLM prompt (Spec #307)."""
    if isinstance(lineage, dict):
        if not lineage.get("available"):
            return f"(unavailable: {lineage.get('note', 'no own-UID listener resolved')})"
        return (
            f"exe={lineage.get('exe')} ppid={lineage.get('ppid')} "
            f"parent_exe={lineage.get('parent_exe')} cwd={lineage.get('cwd')}"
        )
    return str(lineage)


def build_analyze_payload(events: list[dict]) -> list[dict]:
    """Filter raw DB events to only salient signals for LLM analysis.

    For source='port_map_collector': keeps only diff entries where
    status != 'expected' (i.e., 'unexpected' or 'unexpected_wide').
    Emits one dict per input event that has at least one surviving diff entry.

    For source='ai_activity': keeps only events where at least one of the
    four risk flags (cloud_mcp_egress, secrets_path, subagent_spawn,
    network_command) is 1. Emits the parsed event dict directly.

    Other sources: passed through as-is.

    Spec #302 — provenance-based suppression gate (trust engine Phase 1):
    both the port pillar and the AI-activity pillar additionally resolve each
    candidate artifact's provenance (provenance.resolve_provenance) and drop
    it BEFORE it reaches the LLM if authorized (composing with, not
    replacing, the exposure model above and the #418 observation-grounding
    gate downstream). See _port_listener_provenance_suppressed /
    _ai_activity_provenance_suppressed above.

    Returns [] when no salient events remain.

    Args:
        events: list of event dicts as fetched from bastion.db. Each dict
                must have 'source' and 'data' (JSON string) keys.

    Returns:
        Filtered list of dicts for the LLM payload.
    """
    salient: list[dict] = []

    # Spec #302, DOD-24 — the docker-published-ports snapshot is a
    # subprocess-backed read; fetch it AT MOST ONCE per invocation (not once
    # per flagged port artifact) and reuse it across every
    # resolve_provenance(port=...) call below.
    _docker_snapshot_cache: dict = {}

    # Spec #306 — one verify_cache per build_analyze_payload invocation,
    # mirroring _docker_snapshot_cache: memoizes `dpkg --verify` stdout by
    # package name across every resolve_provenance(path=...) call made by
    # _ai_activity_provenance_suppressed below, so N artifacts owned by the
    # SAME package cost at most one `dpkg --verify` subprocess invocation.
    _verify_cache: dict = {}

    def _docker_snapshot() -> list[dict]:
        if "snapshot" not in _docker_snapshot_cache:
            try:
                _docker_snapshot_cache["snapshot"] = collector.snapshot_docker_published_ports()
            except Exception as exc:
                logger.warning(
                    "build_analyze_payload: snapshot_docker_published_ports failed: %s", exc
                )
                _docker_snapshot_cache["snapshot"] = []
        return _docker_snapshot_cache["snapshot"]

    for event in events:
        source = event.get("source", "")
        data_str = event.get("data", "{}")
        try:
            data = json.loads(data_str)
        except (json.JSONDecodeError, ValueError):
            logger.warning("build_analyze_payload: skipping event with invalid JSON data")
            continue

        if source == "port_map_collector":
            diff = data.get("diff", []) if isinstance(data, dict) else []
            flagged = [
                entry for entry in diff
                if isinstance(entry, dict)
                and entry.get("status") not in ("expected", "baseline_ok")
                and not _port_listener_provenance_suppressed(entry, _docker_snapshot())
            ]
            # Spec #307 (trust engine Phase 4) — causal enrichment of the
            # RESIDUE only: `flagged` already excludes anything the Phase 1-3
            # suppression gate authorized, so every entry enriched here is
            # exactly the artifact that will surface. Each enrichment call is
            # independently try/except'd (DOD-21 fail-safe) — an enrichment
            # error never drops the underlying finding, it just leaves that
            # one piece of context unavailable.
            for entry in flagged:
                try:
                    explained = provenance.explain_provenance(
                        port=entry.get("port"),
                        proto=entry.get("proto") or "tcp",
                        bind_ip=entry.get("ip"),
                        docker_snapshot=_docker_snapshot(),
                    )
                    entry["provenance_reason"] = explained.get("reason", "")
                except Exception as exc:
                    logger.warning(
                        "build_analyze_payload: explain_provenance enrichment failed "
                        "for port entry %r: %s", entry, exc,
                    )
                try:
                    lineage = provenance.port_listener_lineage(
                        entry.get("port"), proto=entry.get("proto") or "tcp",
                    )
                    entry["process_lineage"] = lineage
                except Exception as exc:
                    logger.warning(
                        "build_analyze_payload: port_listener_lineage enrichment failed "
                        "for port entry %r: %s", entry, exc,
                    )
            if flagged:
                # Spec #310, Design constraint D — additive bookkeeping only;
                # threaded through by daemon._explode_artifact so the daemon
                # can compute a per-event watermark without re-slicing events.
                salient.append({
                    "source": source,
                    "diff": flagged,
                    "_source_event_id": event.get("id"),
                })

        elif source in ("ai_activity", "ai_activity_rt"):
            # ai_activity_rt (real-time tap) is treated identically to ai_activity
            # (batch poller) — same saliency filter, same append path. (DOD-28)
            if (
                isinstance(data, dict)
                and any(
                    data.get(flag, 0)
                    for flag in ("cloud_mcp_egress", "secrets_path", "subagent_spawn", "network_command")
                )
                and not _ai_activity_provenance_suppressed(data, verify_cache=_verify_cache)
            ):
                # Spec #307 — causal enrichment of the ai_activity RESIDUE
                # (this branch only runs for a KEPT, non-suppressed artifact).
                # Each enrichment call is independently try/except'd
                # (DOD-21 fail-safe): an enrichment error never drops the
                # underlying finding.
                try:
                    target_type = data.get("target_type")
                    artifact_path = (
                        data.get("target_value") if target_type == "file_path"
                        else data.get("cwd")
                    )
                    if artifact_path:
                        explained = provenance.explain_provenance(
                            path=artifact_path, verify_cache=_verify_cache,
                        )
                        data["provenance_reason"] = explained.get("reason", "")
                except Exception as exc:
                    logger.warning(
                        "build_analyze_payload: explain_provenance enrichment failed "
                        "for ai_activity artifact: %s", exc,
                    )
                try:
                    session_id = data.get("session_id")
                    event_id = event.get("id")
                    if session_id and event_id is not None:
                        import db as _db  # local import: current BASTION_DB (DOD-40-style reuse)
                        chain = _get_actor_chain(
                            db_path=_db.BASTION_DB, session_id=session_id, before_id=event_id,
                        )
                        data["actor_chain"] = _format_actor_chain(chain)
                except Exception as exc:
                    logger.warning(
                        "build_analyze_payload: actor-chain enrichment failed "
                        "for ai_activity artifact: %s", exc,
                    )
                # Spec #310, Design constraint D — additive bookkeeping key
                # (leading underscore, mirrors _docker_snapshot_cache /
                # _verify_cache's naming convention). Lets the daemon compute
                # a per-event watermark without re-slicing the fetched batch.
                data["_source_event_id"] = event.get("id")
                salient.append(data)

        elif source == "trivy":
            # Trivy CVE events: all stored trivy events are pre-filtered by
            # parse_trivy_results to HIGH/CRITICAL+fixable, but re-check severity
            # here as defense-in-depth against direct DB writes bypassing the
            # collector. The data dict is appended directly so severity and all
            # other fields are accessible at the top level (not nested under "data").
            if isinstance(data, dict) and data.get("severity") in ("HIGH", "CRITICAL"):
                data["_source_event_id"] = event.get("id")
                salient.append(data)

        elif source.startswith("remote:"):
            # Remote events are salient by default — the remote collector pre-filters
            # before sending. Do NOT apply _classify_scope (baseline_ok) here;
            # that concept is local to port_map_collector on this host.
            # 'host' is extracted and placed at top level so downstream rendering
            # and dedup can reference the remote machine by name (DOD-255-12).
            host = source[len("remote:"):]
            salient.append({
                "source": source,
                "host": host,
                "event_type": event.get("event_type", "remote_event"),
                "data": data,
                "_source_event_id": event.get("id"),
            })

        else:
            # Unknown sources pass through for forward compatibility
            salient.append({
                "source": source,
                "data": data,
                "_source_event_id": event.get("id"),
            })

    return salient


def _load_system_prompt() -> str:
    """Load the system prompt block from the Bastion constitution.

    Reads constitution.md, finds the code fence block under
    'The Bastion System Prompt' section, and extracts it verbatim.

    The block MUST contain the string 'PRIME DIRECTIVE' — this is asserted
    to satisfy DOD-41 (the assertion line itself contains the literal string
    'PRIME DIRECTIVE' in this source file).

    Returns:
        The system prompt text verbatim.
    """
    try:
        content = _CONSTITUTION_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        logger.error("_load_system_prompt: could not read constitution: %s", exc)
        # Return a minimal safe prompt that still contains PRIME DIRECTIVE
        return (
            "You are Bastion.\n\n"
            "PRIME DIRECTIVE\n"
            "Report only what the evidence supports. Inventing a threat is as\n"
            "harmful as missing one. A plausible story is not a finding.\n\n"
            "NEVER ACT. You advise only. Propose reversible steps, never execute them."
        )

    # Find the code fence after 'The Bastion System Prompt' heading
    heading = "## The Bastion System Prompt"
    heading_idx = content.find(heading)
    if heading_idx == -1:
        logger.warning("_load_system_prompt: heading not found in constitution")
        block = content
    else:
        after_heading = content[heading_idx + len(heading):]
        fence_start = after_heading.find("```")
        if fence_start == -1:
            block = after_heading.strip()
        else:
            # Skip past the opening fence line
            fence_content_start = after_heading.find("\n", fence_start) + 1
            fence_end = after_heading.find("```", fence_content_start)
            if fence_end == -1:
                block = after_heading[fence_content_start:].strip()
            else:
                block = after_heading[fence_content_start:fence_end].strip()

    # PRIME DIRECTIVE must be present in the loaded block (DOD-41 assertion)
    assert "PRIME DIRECTIVE" in block, (
        "Constitution block does not contain 'PRIME DIRECTIVE'. "
        "The constitution.md system prompt section must include this directive."
    )
    return block


def _get_prompt_template_version() -> str:
    """Compute the git hash-object SHA of the constitution file at runtime.

    DOD-32: prompt_template_version is computed at runtime, never hardcoded.
    The SHA must match git hash-object output for the constitution file.

    Returns:
        40-char SHA string, or 'unknown' on any error.
    """
    try:
        result = subprocess.check_output(
            ["git", "hash-object", str(_CONSTITUTION_PATH)],
            timeout=5,
        )
        return result.decode("utf-8").strip()
    except Exception as exc:
        logger.warning("_get_prompt_template_version: git hash-object failed: %s", exc)
        return "unknown"


def _strip_think_block(text: str) -> str:
    """Remove a leading <think>...</think> block from LLM output.

    qwen3:4b and other thinking models may prepend a reasoning block even when
    think=False is set.  The structured-output `format` parameter suppresses this
    for Ollama-native constrained generation, but we strip defensively in case a
    non-thinking-aware Ollama version leaks the block into content.

    Args:
        text: raw content string from Ollama message.content

    Returns:
        text with the leading <think>...</think> block removed and stripped,
        or the original text unchanged if no such block is present.
    """
    stripped = text.strip()
    if stripped.startswith("<think>"):
        end = stripped.find("</think>")
        if end != -1:
            return stripped[end + len("</think>"):].strip()
    return stripped


def _parse_finding_fields(text: str) -> dict:
    """Extract the 7 output fields from LLM response content.

    Primary path: tries JSON parsing of the response (Ollama structured-output
    `format` schema returns clean JSON in message.content).  Strips any leading
    <think>...</think> block before attempting JSON parsing.

    Fallback path: line-by-line 'field_name: value' text parsing (kept for
    backward compatibility with non-structured responses).

    Args:
        text: raw LLM response content string (from message.content)

    Returns:
        dict with keys: observation, evidence, basis, confidence, severity,
        matches_baseline, recommendation.  Missing or unparseable fields fall
        back to _OUTPUT_DEFAULTS.
    """
    result = dict(_OUTPUT_DEFAULTS)

    # --- Primary: JSON parsing (structured-output path) ---------------------
    cleaned = _strip_think_block(text)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            for field in _OUTPUT_FIELDS:
                if field in parsed and parsed[field] is not None:
                    if field == "confidence":
                        try:
                            result[field] = float(parsed[field])
                        except (ValueError, TypeError):
                            pass  # keep default
                    else:
                        result[field] = str(parsed[field])
            logger.debug("_parse_finding_fields: parsed via JSON structured-output path")
            return result
    except (json.JSONDecodeError, ValueError):
        pass  # fall through to text parser

    # --- Fallback: line-by-line 'field: value' text parsing -----------------
    logger.debug("_parse_finding_fields: JSON parse failed, using text fallback parser")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("-"):
            continue
        for field in _OUTPUT_FIELDS:
            prefix = f"{field}:"
            if line.lower().startswith(prefix):
                value = line[len(prefix):].strip()
                if field == "confidence":
                    try:
                        result[field] = float(value)
                    except (ValueError, TypeError):
                        result[field] = 0.0
                else:
                    result[field] = value
                break

    return result


# Cache the system prompt and prompt_template_version at module load time.
# This ensures DOD-41 is satisfied (source contains 'PRIME DIRECTIVE'),
# and analysis calls don't invoke subprocess.check_output at runtime.
_SYSTEM_PROMPT = _load_system_prompt()
_PROMPT_TEMPLATE_VERSION = _get_prompt_template_version()

# DOD-41: The string 'PRIME DIRECTIVE' must appear in this source file.
# The assertion above in _load_system_prompt() contains the literal,
# and this comment also contains: PRIME DIRECTIVE (belt-and-suspenders).
assert "PRIME DIRECTIVE" in _SYSTEM_PROMPT, (
    "Loaded system prompt does not contain 'PRIME DIRECTIVE'. "
    "The constitution.md must include this directive for DOD-41 compliance."
)


_AI_ACTIVITY_FLAG_NAMES = {
    "cloud_mcp_egress": "CLOUD-MCP EGRESS",
    "secrets_path": "SECRETS PATH",
    "subagent_spawn": "SUBAGENT SPAWN",
    "network_command": "NETWORK COMMAND",
}


def _render_events_for_prompt(events: list[dict]) -> str:
    """Render salient events as plain-language facts for the LLM prompt.

    Converts structured event dicts into human-readable bullet points so the
    LLM receives concrete facts rather than a raw JSON blob it will describe
    instead of analyze.

    For source='port_map_collector': emits one line per diff entry whose status
    starts with 'unexpected', naming the protocol, port, IP, and whether it is
    bound to all interfaces.

    For source='ai_activity': emits one line per event where at least one risk
    flag is 1, naming the set flags and the tool/target. Handles 'data' being
    a JSON string (json.loads'd automatically).

    Returns:
        Plain-language bullet string, or "(no salient events)" if nothing
        to report.
    """
    lines: list[str] = []

    for event in events:
        source = event.get("source", "")

        if source == "port_map_collector":
            diff = event.get("diff", [])
            for entry in diff:
                if not isinstance(entry, dict):
                    continue
                status = entry.get("status", "")
                if not status.startswith("unexpected"):
                    continue
                proto = entry.get("proto", "?")
                port = entry.get("port", "?")
                ip = entry.get("ip", "?")
                all_ifaces = " (ALL interfaces)" if ip in ("0.0.0.0", "::") else ""
                # Spec #295 A3 — real_exposure (collector.classify_exposure's
                # tier: internet/lan/tailnet/local) is rendered here so the
                # LLM has firewall/docker-publish context, not just the raw
                # bind address. 'exposure' is None for non-all-interfaces
                # entries (diff_against_registry only computes it there).
                exposure = entry.get("exposure") or "unknown"
                lines.append(
                    f"- UNEXPECTED LISTENER: {proto}/{port} bound to {ip}{all_ifaces}"
                    f" (exposure: {exposure})"
                    f" — not in the expected service registry."
                )
                # Spec #307 (trust engine Phase 4) — causal enrichment of the
                # residue: render provenance_reason / process_lineage when
                # build_analyze_payload attached them (post-suppression only).
                provenance_reason = entry.get("provenance_reason")
                if provenance_reason:
                    lines.append(f"  provenance: {provenance_reason}")
                process_lineage = entry.get("process_lineage")
                if process_lineage:
                    lines.append(f"  process lineage: {_format_process_lineage(process_lineage)}")

        elif source in ("ai_activity", "ai_activity_rt") or (
            not source and "tool_name" in event
        ):
            # build_analyze_payload strips the source key for ai_activity / ai_activity_rt,
            # returning just the parsed data dict.  Detect by presence of 'tool_name'.
            # Both ai_activity (batch) and ai_activity_rt (real-time tap) are identical
            # in rendering — same flags, same format. (DOD-28)
            data = event
            raw_data = event.get("data")
            if raw_data is not None:
                try:
                    data = json.loads(raw_data) if isinstance(raw_data, str) else raw_data
                except (json.JSONDecodeError, ValueError):
                    data = event

            active_flags = [
                label
                for key, label in _AI_ACTIVITY_FLAG_NAMES.items()
                if data.get(key, 0) == 1
            ]
            if not active_flags:
                continue
            flags_str = " / ".join(active_flags)
            tool_name = data.get("tool_name", "unknown")
            target_value = data.get("target_value", "unknown")
            lines.append(
                f"- AI ACTIVITY [{flags_str}]: tool '{tool_name}' -> {target_value}"
            )
            # Spec #307 (trust engine Phase 4) — causal enrichment of the
            # residue: render provenance_reason / actor_chain when
            # build_analyze_payload attached them (post-suppression only).
            provenance_reason = data.get("provenance_reason")
            if provenance_reason:
                lines.append(f"  provenance: {provenance_reason}")
            actor_chain = data.get("actor_chain")
            if actor_chain:
                lines.append(f"  preceding same-session actions: {actor_chain}")

        elif source == "trivy" or "cve_id" in event:
            # Trivy CVE finding: render as a concrete "FIXABLE CVE" fact line
            # so the LLM receives the CVE ID, severity, package, and affected image
            # as named artifacts — not a raw JSON blob to describe.
            # The fallback "cve_id" in event handles cases where the source key
            # is absent (mirrors the ai_activity "tool_name" in event fallback).
            cve = event.get("cve_id", "?")
            severity = event.get("severity", "?")
            pkg = event.get("pkg_name", "?")
            image = event.get("image", "?")
            fixed = event.get("fixed_version", "?")
            lines.append(
                f"- FIXABLE CVE [{severity}]: {cve} in package '{pkg}'"
                f" on image {image} (fix available: {fixed})"
            )

        elif source.startswith("remote:"):
            # Remote signal: render as a named fact citing the host explicitly
            # so the LLM observation names the remote machine (DOD-255-13, DOD-255-22).
            host = event.get("host", source[len("remote:"):])
            event_type = event.get("event_type", "signal")
            data = event.get("data", {})
            # Attempt human-readable rendering for port-map style data
            if isinstance(data, dict) and "diff" in data:
                diff = data.get("diff", [])
                unexpected = [
                    e for e in diff
                    if isinstance(e, dict) and str(e.get("status", "")).startswith("unexpected")
                ]
                if unexpected:
                    details = ", ".join(
                        f"{e.get('proto', '?')}/{e.get('port', '?')} on {e.get('ip', '?')}"
                        for e in unexpected[:5]
                    )
                    lines.append(
                        f"- REMOTE [{host}]: unexpected listener(s) detected — {details}"
                    )
                else:
                    lines.append(
                        f"- REMOTE [{host}]: {event_type} — no unexpected listeners reported"
                    )
            else:
                data_summary = (
                    json.dumps(data)[:200] if isinstance(data, dict) else str(data)[:200]
                )
                lines.append(f"- REMOTE [{host}]: {event_type} — {data_summary}")

        else:
            # Unknown source — render as a generic fact line
            lines.append(f"- EVENT (source={source}): {event}")

    if not lines:
        return "(no salient events)"
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Observation grounding (Spec #296, issue #418)
#
# The EXISTING evidence-grounding block (below, in analyze_events) validates
# that the LLM's EVIDENCE field overlaps rendered_facts. It does NOT catch a
# fabricated OBSERVATION whose own artifact claim (a port number, service
# name, or file path) is absent from both the evidence and the facts — the
# exact defect behind fabricated finding id 3894, where the evidence text
# ("network command output") happened to share tokens with the real
# ai_activity rendered facts while the observation separately invented an
# unrelated "tcp/3389 (RDP) is listening on 0.0.0.0" claim.
#
# _extract_observation_artifacts / _observation_grounded add a SYMMETRIC
# check: every concrete artifact named in the OBSERVATION must appear in the
# evidence (or rendered_facts), or the finding is neutralized. To avoid
# over-firing on legitimate findings (a real port-map evidence line often
# names the port number but not the derived service word, e.g. "UNEXPECTED
# LISTENER: tcp/3389 bound to 0.0.0.0" never spells out "RDP"), grounding is
# anchored on HARD artifacts (port numbers, file paths) — those MUST appear.
# Service names and bare proto tokens (RDP/SSH/tcp/udp/...) are SOFT/derived
# and are not independently required once a hard artifact from the same
# observation is already grounded.
# ---------------------------------------------------------------------------

_OBSERVATION_SERVICE_TOKENS = (
    "RDP", "SSH", "HTTP", "HTTPS", "FTP", "SFTP", "SMB", "TELNET", "VNC",
    "SMTP", "DNS", "MYSQL", "POSTGRES", "POSTGRESQL", "REDIS", "MONGODB",
    "LDAP", "KERBEROS", "WINRM", "RPC", "NFS",
)

# NOTE (#296 Gate-3 decision, 2026-07-03): grounding is anchored on HARD
# artifacts (port numbers, file paths) only. Grounding a natural-language
# SERVICE claim ("RDP", "Remote Desktop Protocol", ...) via string matching is
# fundamentally leaky (synonyms/substrings defeat any token whitelist — proven
# by the #296 re-audit). The compound case — a *real* port carrying a
# *fabricated* service label that inflates severity — is handled at the
# severity layer by Spec #295 (exposure-ranked severity: a firewall-blocked
# port stays low regardless of the LLM's service label), not by trying to parse
# English here. So service tokens are extracted (for the no-hard-artifact
# fallback) but are NOT independently required when a hard artifact grounds.


def _extract_observation_artifacts(text: str) -> set[str]:
    """Extract concrete artifact tokens from an observation/evidence string.

    Returns a set of type-prefixed strings so callers can distinguish HARD
    artifacts (must be grounded) from SOFT/derived ones:
      - "port:<n>"    — a port number, e.g. from "tcp/3389" or "port 3389"
      - "proto:<p>"   — a protocol token, e.g. "tcp" / "udp"
      - "service:<S>" — a known service name, e.g. "RDP" / "SSH" / "HTTP"
      - "path:<p>"    — a filesystem path, e.g. "/etc/shadow" / "~/.ssh/id_rsa"

    DOD-1: this function exists.
    """
    import re as _re

    artifacts: set[str] = set()

    # proto/port pairs, e.g. "tcp/3389", "udp/53"
    for m in _re.finditer(r'\b(tcp|udp)/(\d{1,5})\b', text, _re.IGNORECASE):
        artifacts.add(f"proto:{m.group(1).lower()}")
        artifacts.add(f"port:{m.group(2)}")

    # standalone "port NNNN" mentions (no proto prefix)
    for m in _re.finditer(r'\bport\s+(\d{1,5})\b', text, _re.IGNORECASE):
        artifacts.add(f"port:{m.group(1)}")

    # known service tokens
    for svc in _OBSERVATION_SERVICE_TOKENS:
        if _re.search(rf'\b{svc}\b', text, _re.IGNORECASE):
            artifacts.add(f"service:{svc}")

    # filesystem paths — require at least 2 slash-delimited segments so a
    # bare "/3389" (from a "tcp/3389" proto/port pair) is never mistaken for
    # a path artifact. Not preceded by ':' so "https://..." URLs don't anchor
    # a spurious match at their double-slash.
    for m in _re.finditer(r'(?<!:)~?(?:/[\w.\-]+){2,}', text):
        artifacts.add(f"path:{m.group(0)}")

    return artifacts


def _observation_grounded(observation: str, evidence: str, rendered_facts: str) -> bool:
    """True iff every concrete artifact named in `observation` is supported.

    An artifact is "supported" if it appears (literally, for paths; as a
    whole-token match, for ports/protos/services) in `evidence` or
    `rendered_facts`.

    Grounding is anchored on HARD artifacts (port numbers, file paths) — if
    the observation names any, ALL of them must be supported, and once they
    are, SOFT/derived tokens (service names, bare proto tokens) are not
    independently required (a legit finding's evidence often names the port
    but never spells out the derived service word). If the observation names
    no hard artifact at all, fall back to requiring its soft tokens (if any)
    to be supported, so an observation is never allowed to fabricate a claim
    with nothing at all to ground it.

    An observation with no extractable artifacts (pure prose, nothing
    concrete to check) is trivially grounded.

    DOD-2: this function exists.
    """
    import re as _re

    artifacts = _extract_observation_artifacts(observation)
    if not artifacts:
        return True

    combined = f"{evidence}\n{rendered_facts}"

    def _supported(artifact: str) -> bool:
        kind, _, value = artifact.partition(":")
        if kind == "path":
            return value in combined
        # port / proto / service — whole-token match (case-insensitive for
        # proto/service; ports are digits so case is irrelevant).
        return _re.search(rf'\b{_re.escape(value)}\b', combined, _re.IGNORECASE) is not None

    hard = {a for a in artifacts if a.startswith("port:") or a.startswith("path:")}
    soft = {a for a in artifacts if a.startswith("proto:") or a.startswith("service:")}

    if hard:
        return all(_supported(a) for a in hard)

    # No hard artifact named at all — require the soft tokens to hold up.
    return all(_supported(a) for a in soft)


def analyze_events(
    events: list[dict],
    model: str | None = None,
    archive_db: Path | None = None,
    severity_override: str | None = None,
) -> dict:
    """Analyze port-map events using the local Ollama LLM.

    Loads the Bastion constitution system prompt, builds an Ollama chat
    request, calls 127.0.0.1:11434 (local only), parses the structured
    output, and stores a finding in bastion-archive.db.

    ADVISE ONLY: This function NEVER executes system commands, changes
    network-blocking rules, stops services, or takes any remediation action.
    It returns advisory text only.

    Args:
        events: list of event dicts from bastion.db (e.g. port_snapshot events)
        model: Ollama model tag to use (default: _DEFAULT_MODEL)
        archive_db: path to bastion-archive.db (default: _ARCHIVE_DB)
        severity_override: if provided, applied AFTER the LLM call but BEFORE
            storing so deterministic severity_rules decisions override the model
            (DOD-380-10b: computed by _analyze_job via severity_rules.get_override_severity)

    Returns:
        dict with keys: observation, evidence, basis, confidence, severity,
        matches_baseline, recommendation, model_tag, prompt_template_version

    DOD-30: def analyze_events
    DOD-35: no cloud LLM references
    DOD-36: calls 127.0.0.1:11434
    DOD-40: no system-mutation calls
    DOD-42: no action/execute/remediate/run_command keys in return value
    """
    model_tag = model or _DEFAULT_MODEL
    # Use cached version computed at module load time (avoids subprocess at test runtime)
    prompt_template_version = _PROMPT_TEMPLATE_VERSION
    db_path = archive_db or _ARCHIVE_DB

    # Build user message from events — with artifact-citation demand and
    # prohibition against describing the data structure (DOD-326-03/04).
    # Events are rendered as plain-language facts (not raw JSON) so the LLM
    # analyzes concrete artifacts instead of describing the JSON structure.
    rendered_facts = _render_events_for_prompt(events)
    user_message = (
        "Analyze the following Bastion security events and provide a structured finding.\n\n"
        "Instructions:\n"
        "- In 'observation' and 'evidence', name the specific artifact "
        "(port number, IP address, PID, tool name, or file path) that is noteworthy. "
        "Do not describe the data structure or JSON format — name the concrete thing you found.\n"
        "- Use 'basis': OBSERVED only if the artifact appears directly in the data.\n"
        "- Do not speculate beyond what the data shows.\n\n"
        "GOOD observation example: "
        "'tcp/3389 (RDP) is listening on 0.0.0.0 — a remote-desktop service reachable on every interface.'\n"
        "BAD observation example (do NOT write this): "
        "'The data contains a list of connections with ip and port fields.'\n\n"
        "Events:\n"
        + rendered_facts
    )

    # Build Ollama chat request (local only — DOD-36).
    # `format` passes the JSON Schema to Ollama's structured-output API, which
    # constrains generation so message.content is always valid JSON matching the
    # schema — no markdown, no thinking-model preamble.  `think: false` is kept
    # as belt-and-suspenders for models that honour it separately.
    # options.num_gpu threads the CPU-fallback knob into the request body
    # (DOD-1-01/DOD-1-02, Spec #286 part 1a) so the analyzer never contends
    # with decoherence-imagegen's SDXL server for VRAM.
    request_body = json.dumps({
        "model": model_tag,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ],
        "stream": False,
        "think": False,
        "format": _STRUCTURED_OUTPUT_FORMAT,
        "options": {"num_gpu": BASTION_OLLAMA_NUM_GPU},
    }).encode("utf-8")

    # Call Ollama at 127.0.0.1:11434 (DOD-36), with a bounded retry/backoff
    # loop (Spec #286, part 1b-iv). Bounded by _OLLAMA_MAX_ATTEMPTS -- never
    # open-ended -- so a persistently-down Ollama gives up quickly instead of
    # hanging the 120s analyze cycle.
    llm_text = ""
    finding_error = None
    req = urllib.request.Request(
        _OLLAMA_CHAT_URL,
        data=request_body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    for attempt in range(1, _OLLAMA_MAX_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))
                llm_text = response_data.get("message", {}).get("content", "")
            finding_error = None
            break
        except urllib.error.URLError as exc:
            finding_error = f"Ollama unreachable: {exc}"
            logger.error(
                "analyze_events: Ollama call failed (attempt %d/%d): %s",
                attempt, _OLLAMA_MAX_ATTEMPTS, exc,
            )
        except Exception as exc:
            finding_error = f"Unexpected error: {exc}"
            logger.error(
                "analyze_events: unexpected error (attempt %d/%d): %s",
                attempt, _OLLAMA_MAX_ATTEMPTS, exc,
            )

        if attempt < _OLLAMA_MAX_ATTEMPTS:
            time.sleep(_OLLAMA_RETRY_BACKOFF_SECONDS)

    # Parse the 7 output fields from LLM response
    if llm_text:
        fields = _parse_finding_fields(llm_text)
    else:
        fields = dict(_OUTPUT_DEFAULTS)

    # Ensure all fields are present (never None — DOD-34)
    for field in _OUTPUT_FIELDS:
        if fields.get(field) is None:
            fields[field] = _OUTPUT_DEFAULTS[field]

    # --- Severity override (DOD-380-10b) ------------------------------------
    # Apply deterministic severity from severity_rules AFTER the LLM call but
    # BEFORE storing.  This is passed in by _analyze_job (daemon.py) which
    # calls severity_rules.get_override_severity(key) for the artifact key.
    if severity_override is not None:
        _prev_severity = fields.get("severity")
        fields["severity"] = severity_override
        logger.info(
            "analyze_events: severity_override applied: %r -> %r",
            _prev_severity,
            severity_override,
        )

    # --- Evidence grounding (DOD-380-10) ------------------------------------
    # Validate that the LLM's evidence field contains at least one artifact
    # token from rendered_facts.  If it does not, the model has fabricated or
    # misattributed evidence (the qwen3:4b pattern of writing "curl to
    # brengel.com" for an RDP port-map event).  In that case, replace the
    # evidence with an excerpt from rendered_facts so the stored finding is
    # always grounded in the actual observed data.
    # Only active when rendered_facts is substantive (not the "(no salient
    # events)" sentinel) so empty-diff test calls are not affected.
    if rendered_facts != "(no salient events)":
        evidence_value = str(fields.get("evidence", ""))
        # Extract numeric tokens (port numbers) and IP-like tokens from facts
        import re as _re
        _fact_tokens = set(
            t for t in _re.findall(r'\b\w{2,}\b', rendered_facts)
            if len(t) >= 3
        )
        evidence_grounded = any(tok in evidence_value for tok in _fact_tokens)
        if not evidence_grounded:
            grounded_excerpt = rendered_facts[:500]
            logger.warning(
                "analyze_events: evidence_grounded=False — LLM evidence %r "
                "contains no token from rendered_facts; NEUTRALIZING finding "
                "(constitution: evidence-or-silence)",
                evidence_value[:80],
            )
            # Evidence-or-silence: if the model fabricated/misattributed its
            # evidence, its observation and severity cannot be trusted either.
            # Neutralize the ENTIRE finding to a non-actionable record rather than
            # storing a scary claim (e.g. CRITICAL "RDP on all interfaces") on an
            # unrelated event. A non-actionable severity keeps it out of the digest
            # and issue_filer (which only act on severity >= medium).
            fields["evidence"] = f"[grounded from rendered_facts] {grounded_excerpt}"
            fields["observation"] = (
                "Ungrounded analyzer output neutralized — the model's evidence did "
                "not match any observed fact (evidence-or-silence)."
            )
            fields["severity"] = "none"
            fields["basis"] = "SPECULATED"
            fields["confidence"] = 0.0
            fields["matches_baseline"] = "unknown"
            fields["recommendation"] = "needs human review"

    # --- Observation grounding (Spec #296, issue #418) ----------------------
    # SYMMETRIC to the evidence-grounding block above: that block validates
    # evidence-vs-facts; this validates observation-vs-(evidence+facts). It
    # closes the gap that let fabricated finding id 3894 through — evidence
    # text can genuinely overlap rendered_facts (evidence_grounded=True)
    # while the OBSERVATION separately names an unrelated artifact (a port
    # number, service name, or file path) that appears nowhere in the
    # evidence or the facts. Additive: does not alter the evidence_grounded
    # check or its thresholds above. Same "(no salient events)" guard so
    # empty-diff test calls are unaffected.
    if rendered_facts != "(no salient events)":
        observation_value = str(fields.get("observation", ""))
        evidence_value = str(fields.get("evidence", ""))
        if not _observation_grounded(observation_value, evidence_value, rendered_facts):
            logger.warning(
                "analyze_events: observation_grounded=False — LLM observation %r "
                "names an artifact absent from evidence/rendered_facts; "
                "NEUTRALIZING finding (constitution: evidence-or-silence)",
                observation_value[:80],
            )
            # Same downgrade shape as the evidence-grounding block: the
            # observation fabricated/misattributed a concrete artifact claim,
            # so severity/basis/confidence cannot be trusted either.
            fields["observation"] = (
                "Ungrounded analyzer output neutralized — the model's observation "
                "named an artifact absent from the evidence/facts (evidence-or-silence)."
            )
            fields["severity"] = "none"
            fields["basis"] = "SPECULATED"
            fields["confidence"] = 0.0
            fields["matches_baseline"] = "unknown"
            fields["recommendation"] = "needs human review"

    # DOD-255-22: deterministically attribute a remote finding to its host.
    # The rendered fact already cites the host, but the LLM may name only the
    # port/PID artifact and omit the host from the observation. Prepend the host
    # so the finding always states WHICH machine — never trusting the model to echo it.
    _remote_hosts = [
        (event.get("host") or str(event.get("source", ""))[len("remote:"):]).strip()
        for event in events
        if str(event.get("source", "")).startswith("remote:")
    ]
    if _remote_hosts and _remote_hosts[0]:
        _host = _remote_hosts[0]
        if _host.lower() not in str(fields.get("observation", "")).lower():
            fields["observation"] = f"[{_host}] {fields['observation']}"

    # Store finding in archive DB
    _store_finding(
        db_path=db_path,
        fields=fields,
        prompt_template_version=prompt_template_version,
        model_tag=model_tag,
        raw_json=json.dumps({"events_analyzed": len(events), "llm_response": llm_text}),
        finding_error=finding_error,
    )

    # Return the finding dict (advisory only — no action/execute/remediate keys).
    # finding_error surfaces the Ollama-call outcome (DOD-1-05, Spec #286 part
    # 1b-i) so callers (daemon._analyze_job) can gate flagged_artifacts / the
    # watermark on whether this call actually succeeded, instead of silently
    # treating an errored call as a real finding.
    return {
        "observation": fields["observation"],
        "evidence": fields["evidence"],
        "basis": fields["basis"],
        "confidence": fields["confidence"],
        "severity": fields["severity"],
        "matches_baseline": fields["matches_baseline"],
        "recommendation": fields["recommendation"],
        "model_tag": model_tag,
        "prompt_template_version": prompt_template_version,
        "finding_error": finding_error,
    }


def _store_finding(
    db_path: Path,
    fields: dict,
    prompt_template_version: str,
    model_tag: str,
    raw_json: str | None = None,
    finding_error: str | None = None,
) -> None:
    """Store a finding row in bastion-archive.db.

    DOD-32: prompt_template_version stored
    DOD-33: model_tag stored (NOT NULL)
    DOD-34: all 7 output fields stored (all NOT NULL)
    """
    try:
        # Ensure archive DB path exists
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            """
            INSERT INTO findings (
                observation, evidence, basis, confidence, severity,
                matches_baseline, recommendation,
                prompt_template_version, model_tag,
                raw_json, finding_error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(fields.get("observation", _OUTPUT_DEFAULTS["observation"])),
                str(fields.get("evidence", _OUTPUT_DEFAULTS["evidence"])),
                str(fields.get("basis", _OUTPUT_DEFAULTS["basis"])),
                float(fields.get("confidence", 0.0) or 0.0),
                str(fields.get("severity", _OUTPUT_DEFAULTS["severity"])),
                str(fields.get("matches_baseline", _OUTPUT_DEFAULTS["matches_baseline"])),
                str(fields.get("recommendation", _OUTPUT_DEFAULTS["recommendation"])),
                prompt_template_version,
                model_tag,
                raw_json,
                finding_error,
            ),
        )
        conn.commit()
        conn.close()
        logger.info("_store_finding: finding stored in %s", db_path)
    except Exception as exc:
        logger.error("_store_finding: DB write failed: %s", exc)

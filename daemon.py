#!/usr/bin/env python3
"""
daemon.py — Bastion security intelligence daemon.

Flask + APScheduler daemon bound to 127.0.0.1:5007 (loopback only, never 0.0.0.0).
Provides /health, /metrics, and /findings endpoints.
APScheduler runs the port-map collector every 60 seconds.

Usage:
    .venv/bin/python3 daemon.py             # start daemon
    .venv/bin/python3 daemon.py --init-only # init DBs and exit 0

DOD-10: --init-only exits 0 without binding a socket
DOD-11: after --init-only, no server on 5007
DOD-12: GET /health returns {"status": "ok", ...}
DOD-13: ss shows 127.0.0.1:5007
DOD-14: no 0.0.0.0:5007
DOD-15: GET /metrics returns Prometheus text with bastion_ prefix
DOD-16: SIGTERM causes clean exit with code 0
DOD-28: collector job fires within 60s (uses next_run_time=now)
DOD-43: only bastion on 5007
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from flask import Flask, jsonify, request
from prometheus_client import CollectorRegistry, Gauge, generate_latest, CONTENT_TYPE_LATEST

import classify
import db as _db
import collector as _collector
import analyzer as _analyzer
import ai_collector as _ai_collector
import trivy_collector as _trivy_collector
import remote_collector as _remote_collector
import severity_rules as _severity_rules
import authtap

# ---------------------------------------------------------------------------
# BASE_DIR and DB paths — env-overridable
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
BASTION_DB = BASE_DIR / "bastion.db"
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

# ---------------------------------------------------------------------------
# Real-time tap spool — written by bastion-tap.py PostToolUse hook (Spec #251)
# ---------------------------------------------------------------------------
_TAP_SPOOL_PATH: Path = Path(
    os.environ.get(
        "BASTION_TAP_SPOOL",
        str(Path.home() / ".bastion-queue" / "tap.jsonl"),
    )
)
# Bounded-read cap per drain tick, and a hard force-truncate ceiling for a
# pathologically oversized spool (Spec #309, DOD-26/28).
_TAP_MAX_DRAIN_BYTES = 8_000_000
_TAP_FORCE_TRUNCATE_BYTES = 50_000_000

# Watermark (byte offset into _TAP_SPOOL_PATH) -- persisted in bastion.db's
# settings table under key 'tap_wm' so it survives a daemon restart
# (Spec #309, DOD-27). Read once at import time; _persist_tap_watermark()
# below keeps the DB copy in sync on every successful drain tick.
_tap_wm: int = int(_db.get_setting("tap_wm", "0", BASTION_DB) or "0")

# ---------------------------------------------------------------------------
# POST /findings hardening constants (Spec #309, red-team remediation 1/N)
# ---------------------------------------------------------------------------
_FINDINGS_TOKEN_PATH: Path = Path(
    os.environ.get(
        "BASTION_FINDINGS_TOKEN_PATH",
        str(Path.home() / ".bastion-queue" / "findings.token"),
    )
)

# Loopback-only Host-header allowlist -- Werkzeug does not validate the Host
# header by default, which permits DNS-rebinding attacks (DOD-11/12).
_ALLOWED_HOSTS = {"127.0.0.1:5007", "localhost:5007"}
_ALLOWED_ORIGINS = {f"http://{h}" for h in _ALLOWED_HOSTS} | {
    f"https://{h}" for h in _ALLOWED_HOSTS
}

# Ingest caps on POST /findings -- values mirror remote_collector.py's
# existing _MAX_BATCH_EVENTS/_MAX_DATA_LEN/_MAX_EVENT_TYPE_LEN so the local
# HTTP ingest surface enforces the same limits the remote pull path already
# does (DOD-18/19/20).
_FINDINGS_MAX_BATCH_EVENTS = 500
_FINDINGS_MAX_DATA_LEN = 4096
_FINDINGS_MAX_EVENT_TYPE_LEN = 64

# Reserved source names a caller must never be able to forge on POST
# /findings -- these are written only by the daemon's own local collector
# jobs (or, for the remote:* prefix, only by the outbound remote-pull job)
# (DOD-21/22).
_RESERVED_SOURCE_PREFIXES = ("port_map_collector", "ai_activity", "ai_activity_rt", "trivy")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Version and start time — populated in main() before server start
# ---------------------------------------------------------------------------
_VERSION: str = "v0"
_start_time: float = 0.0

# ---------------------------------------------------------------------------
# APScheduler
# ---------------------------------------------------------------------------
_scheduler = BackgroundScheduler(
    job_defaults={
        "misfire_grace_time": 120,
        "coalesce": True,
        "max_instances": 1,
    }
)

# ---------------------------------------------------------------------------
# Flask application
# ---------------------------------------------------------------------------
app = Flask(__name__)
# DOD-17: reject any body over 1,000,000 bytes with 413 before it is buffered.
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
# NOTE: no cross-origin support library wired in here -- no browser client
# for this daemon exists (Spec #309, red-team finding #2). The removed
# Flask-CORS dependency reflected the caller's Origin by default, which is
# exactly what test_no_cors_header_reflected closes off.


@app.before_request
def _enforce_allowed_host():
    """Reject any request whose Host header is not in _ALLOWED_HOSTS (DOD-11/12).

    Werkzeug does not validate the Host header by default, which permits
    DNS-rebinding: a page served from an attacker-controlled domain can
    resolve to 127.0.0.1 and issue same-origin-looking requests to this
    daemon. Applies globally, to every route.
    """
    host = request.headers.get("Host", "")
    if host not in _ALLOWED_HOSTS:
        return jsonify({"error": "invalid host"}), 400


def _load_findings_token() -> str:
    """Read the POST /findings shared-secret token file.

    Returns "" on any error (missing file, permission denied, etc.) -- a
    fail-closed input to remote_collector.validate_remote_token, which
    itself refuses to authenticate against an empty expected value
    (DOD-7: no token file configured means every request is rejected,
    even one presenting a plausible-looking token).

    The token is never hardcoded here and never committed: it lives in a
    0600 file the operator creates and manages, mirroring _TAP_SPOOL_PATH's
    own ~/.bastion-queue/ convention (already .gitignore'd).
    """
    try:
        return _FINDINGS_TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _is_cross_origin_request() -> bool:
    """True if this request's Origin or Referer identifies a page other than this daemon.

    DOD-13: even a correctly-tokened POST /findings must be rejected if it
    carries an Origin/Referer that isn't this daemon itself -- defeats a
    same-host malicious page that stole or guessed the token.
    """
    origin = request.headers.get("Origin")
    if origin and origin not in _ALLOWED_ORIGINS:
        return True

    referer = request.headers.get("Referer")
    if referer:
        parsed = urlsplit(referer)
        referer_origin = f"{parsed.scheme}://{parsed.netloc}"
        if referer_origin not in _ALLOWED_ORIGINS:
            return True

    return False


def _is_reserved_source(source) -> bool:
    """True if a caller-supplied source impersonates a reserved collector or the remote-pull channel.

    DOD-21/22: a same-host caller must not be able to forge
    source='trivy'/'ai_activity'/'ai_activity_rt'/'port_map_collector' rows
    (reserved for this daemon's own local collector jobs) or
    source='remote:<host>' rows (reserved for the outbound remote-pull job).
    """
    # Post-audit (Spec #309): a non-string source is never a valid reserved
    # source; normalize case + surrounding whitespace so 'Trivy' / ' trivy ' /
    # 'Remote:<host>' cannot bypass the reserved-namespace block.
    if not isinstance(source, str):
        return False
    normalized = source.strip().lower()
    return normalized in _RESERVED_SOURCE_PREFIXES or normalized.startswith("remote:")

# ---------------------------------------------------------------------------
# Prometheus metrics — all bastion_ prefixed (DOD-15)
# ---------------------------------------------------------------------------
_metrics_registry = CollectorRegistry()
_gauge_events_total = Gauge(
    "bastion_events_total",
    "Total events in bastion.db",
    registry=_metrics_registry,
)
_gauge_findings_total = Gauge(
    "bastion_findings_total",
    "Total findings in bastion-archive.db",
    registry=_metrics_registry,
)
_gauge_uptime_seconds = Gauge(
    "bastion_uptime_seconds",
    "Seconds since daemon start",
    registry=_metrics_registry,
)


@app.route("/health")
def health():
    """Return daemon health JSON.

    DOD-12: returns {"status": "ok", "version": ..., "uptime_seconds": ...}
    """
    return jsonify({
        "status": "ok",
        "version": _VERSION,
        "uptime_seconds": int(time.time() - _start_time),
    })


@app.route("/metrics")
def metrics():
    """Expose Prometheus metrics with bastion_ prefix.

    DOD-15: curl /metrics | grep -c 'bastion_' >= 1
    """
    from flask import Response

    # Update gauges from DBs
    try:
        conn = _db.get_connection(BASTION_DB)
        n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        conn.close()
        _gauge_events_total.set(n_events)
    except Exception as exc:
        logger.warning("metrics: bastion.db read failed: %s", exc)

    try:
        conn = _db.get_connection(ARCHIVE_DB)
        n_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        conn.close()
        _gauge_findings_total.set(n_findings)
    except Exception as exc:
        logger.warning("metrics: bastion-archive.db read failed: %s", exc)

    _gauge_uptime_seconds.set(time.time() - _start_time)

    return Response(
        generate_latest(_metrics_registry),
        mimetype=CONTENT_TYPE_LATEST,
    )


@app.route("/findings", methods=["POST"])
def findings():
    """Accept event payload and store in events table.

    Hardened per Spec #309 (red-team remediation 1/N):
      1. Authenticated via X-Bastion-Token, checked BEFORE any body parsing
         (DOD-4: a missing token + malformed body -> 401, never 400).
      2. Cross-origin Origin/Referer rejected even with a correct token
         (DOD-13).
      3. Content-Type must be application/json (415) and body must be
         <= MAX_CONTENT_LENGTH (413) -- both enforced by plain
         request.get_json() + app.config["MAX_CONTENT_LENGTH"] (DOD-16/17).
      4. Batch clamped to _FINDINGS_MAX_BATCH_EVENTS, each item's serialized
         data clamped to _FINDINGS_MAX_DATA_LEN (DOD-19/20).
      5. Caller-supplied reserved/remote:* sources are dropped, not honored
         -- the rest of a mixed batch still inserts (DOD-21/22).

    DOD-19 (original): endpoint receives payload from writer.py
    """
    # --- 1. Auth FIRST, before any body access (DOD-4) ---
    provided_token = request.headers.get("X-Bastion-Token", "")
    expected_token = _load_findings_token()
    if not _remote_collector.validate_remote_token(provided_token, expected_token):
        return jsonify({"error": "unauthorized"}), 401

    # --- 2. Cross-origin rejection (DOD-13) ---
    if _is_cross_origin_request():
        return jsonify({"error": "cross-origin request rejected"}), 403

    # --- 3. Content-Type + size (415/413 auto-raised by Werkzeug) ---
    body = request.get_json()
    if body is None:
        return jsonify({"error": "malformed JSON"}), 400
    if not isinstance(body, list):
        return jsonify({"error": "payload must be a JSON array"}), 400

    # --- 4. Batch cap (DOD-19) ---
    if len(body) > _FINDINGS_MAX_BATCH_EVENTS:
        body = body[:_FINDINGS_MAX_BATCH_EVENTS]

    import json as _json
    written = 0
    conn = None
    try:
        conn = _db.get_connection(BASTION_DB)
        conn.execute("PRAGMA journal_mode=WAL")
        for item in body:
            # Per-item fault isolation (Spec #309 post-audit): one malformed
            # item (non-string source, unserializable data, ...) is SKIPPED,
            # never fatal to the batch — the mixed-batch contract (spec §3).
            try:
                source = item.get("source", "writer") if isinstance(item, dict) else "writer"
                # --- 5. Reserved-source guard (DOD-21/22) -- skip, don't 400.
                # A non-string source is malformed/forged -> skip; the guard
                # normalizes case+whitespace so no variant bypasses it.
                if not isinstance(source, str) or _is_reserved_source(source):
                    continue
                event_type = item.get("event_type", "finding") if isinstance(item, dict) else "finding"
                event_type = str(event_type)[:_FINDINGS_MAX_EVENT_TYPE_LEN]
                data = _json.dumps(item)[:_FINDINGS_MAX_DATA_LEN]  # DOD-20
                conn.execute(
                    "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
                    (source, event_type, data),
                )
                written += 1
            except Exception as item_exc:
                logger.warning("findings: skipped malformed item: %s", item_exc)
                continue
        conn.commit()
    except Exception as exc:
        logger.error("findings: DB write failed: %s", exc)
        return jsonify({"error": "internal error"}), 500
    finally:
        if conn is not None:
            conn.close()

    return jsonify({"written": written})


# ---------------------------------------------------------------------------
# Collector job — fires immediately on startup (next_run_time=now) + every 60s
# DOD-28: events COUNT from port_map_collector >= 1 after 65s
# ---------------------------------------------------------------------------
def _collect_job() -> None:
    """APScheduler job: collect port snapshot and store in bastion.db."""
    try:
        _collector.collect_and_store(BASTION_DB)
    except Exception as exc:
        logger.error("_collect_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Analyzer job — runs every 120s, analyzes not-yet-analyzed events (DOD-44)
# Mirror: ~/resonance/daemon.py interval-based job pattern.
# Idempotent: tracks last analyzed event id in settings to avoid re-analyzing.
# Degrades gracefully if Ollama is down (logs warning, emits no finding).
#
# Article VII (The world breathes): produce AT MOST one finding PER ARTIFACT
# per run, deduped via flagged_artifacts table in bastion-archive.db.
# Each salient artifact gets its own LLM call with a single-item payload so
# the model names one concrete thing (not a generic list summary).
# ---------------------------------------------------------------------------
_ANALYZE_INTERVAL_SECONDS = 120
# Hard cap on raw events passed to build_analyze_payload per run.
_ANALYZE_SAMPLE_LIMIT = 50
# Max NEW artifact findings written per run (Article VII — one finding per run
# originally; amended to per-artifact cap to prevent cardinality explosion).
PER_RUN_FINDING_CAP = 10


def _normalize_port_key(proto: str, port: int | str, ip: str) -> str:
    """Normalize proto/port@ip to a stable canonical key string.

    Normalization rules (WS1 dedup fix — DOD-380-01/02/03/04):
      - Strip the IPv6 protocol suffix: tcp6 -> tcp, udp6 -> udp
        (tcp6 and tcp are the SAME protocol seen from different socket families)
      - Normalize all-interfaces IPv6 address: '::' -> '0.0.0.0'
        (both mean "bound on every interface"; must produce one dedup key)

    Args:
        proto: protocol string (e.g. 'tcp', 'tcp6', 'udp', 'udp6')
        port:  port number (int or str)
        ip:    IP address string (e.g. '0.0.0.0', '::', '127.0.0.1')

    Returns:
        Canonical "{proto}/{port}@{ip}" string, e.g. "tcp/3389@0.0.0.0".
    """
    # Strip IPv6-specific protocol suffix (tcp6 -> tcp, udp6 -> udp)
    normalized_proto = proto[:-1] if (len(proto) > 1 and proto.endswith("6")) else proto
    # Normalize all-interfaces IPv6 to canonical all-interfaces form
    normalized_ip = "0.0.0.0" if ip == "::" else ip
    return f"{normalized_proto}/{port}@{normalized_ip}"


def _artifact_dedup_key(artifact: dict) -> str:
    """Compute a stable dedup key for a salient artifact.

    For port_map_collector artifacts:
      key = "port:{proto}/{port}@{ip}"
      e.g. "port:tcp/27020@0.0.0.0"
      Proto/IP are normalized via _normalize_port_key so tcp6/3389@:: and
      tcp/3389@0.0.0.0 produce the SAME key (DOD-380-02).

    For remote:* artifacts (after _explode_artifact, single diff entry):
      key = "remote:{host}:{proto}/{port}@{ip}"
      e.g. "remote:winhost:tcp/3389@0.0.0.0"
      Normalized so :: and 0.0.0.0 yield the same key (DOD-380-04).
      The port/ip are extracted from data.diff[0] for a stable, per-artifact
      key — NOT from the raw data blob which contains ephemeral ports.

    For ai_activity artifacts:
      key = "ai:{tool_name}:{target_value}:{flags}"
      where flags = sorted comma-joined list of active risk-flag names
      e.g. "ai:Read:/home/user/.ssh/id_rsa:secrets_path"

    Returns a deterministic string that uniquely identifies this artifact
    so we can detect and skip re-analysis of the same artifact.
    """
    source = artifact.get("source", "")
    if source == "port_map_collector":
        # Each port_map artifact contains a single diff entry (post-explode).
        # Use _normalize_port_key so tcp6/3389@:: == tcp/3389@0.0.0.0 (DOD-380-02).
        diff = artifact.get("diff", [])
        if diff:
            entry = diff[0]
            proto = entry.get("proto", "?")
            port = entry.get("port", "?")
            ip = entry.get("ip", "?")
            return f"port:{_normalize_port_key(proto, port, ip)}"
        return f"port:unknown@{artifact}"

    elif source in ("ai_activity", "ai_activity_rt") or (not source and "tool_name" in artifact):
        # ai_activity / ai_activity_rt artifacts: data was already parsed by
        # build_analyze_payload which appends the data dict directly for both.
        data = artifact
        tool_name = data.get("tool_name", "unknown")
        target_value = data.get("target_value", "unknown")
        _AI_FLAGS = ("cloud_mcp_egress", "secrets_path", "subagent_spawn", "network_command")
        active_flags = sorted(f for f in _AI_FLAGS if data.get(f, 0) == 1)
        flags_str = ",".join(active_flags)
        return f"ai:{tool_name}:{target_value}:{flags_str}"

    elif source == "trivy":
        # Trivy CVE artifacts: key = "trivy:<image>:<cve_id>"
        # Uniquely identifies one CVE on one container image (DOD-13).
        image = artifact.get("image", "unknown")
        cve_id = artifact.get("cve_id", "unknown")
        return f"trivy:{image}:{cve_id}"

    elif source.startswith("remote:"):
        # Remote host artifact: extract host name and normalize the port/ip from
        # the diff so the key is STABLE across poll cycles (DOD-380-03/04).
        # The old content-blob key included ephemeral ports (e.g. 49672) and
        # ::/$0.0.0.0 variants, causing every poll cycle to produce a new key
        # and bypassing dedup entirely.
        host = artifact.get("host") or source[len("remote:"):]
        data = artifact.get("data", {})
        if isinstance(data, dict) and "diff" in data:
            diff = data.get("diff", [])
            if diff and isinstance(diff[0], dict):
                entry = diff[0]
                proto = entry.get("proto", "?")
                port = entry.get("port", "?")
                ip = entry.get("ip", "?")
                return f"remote:{host}:{_normalize_port_key(proto, port, ip)}"
        # Fallback for non-port-diff remote events (e.g. raw status pings)
        event_type = artifact.get("event_type", "unknown")
        return f"remote:{host}:{event_type}"

    else:
        # Generic source — use string representation as key
        return f"other:{source}:{str(artifact)[:100]}"


def _explode_artifact(artifact: dict) -> list[dict]:
    """Explode a multi-entry port artifact into single-entry artifacts.

    build_analyze_payload can return a single artifact dict with multiple
    diff entries (e.g. one event with two unexpected ports).  For per-artifact
    analysis, we split these so each diff entry becomes its own single-item
    artifact.  ai_activity and trivy artifacts are already single-event, so
    they are returned as-is in a one-element list.

    Handles two multi-port artifact sources:
      - port_map_collector: split via artifact["diff"]
      - remote:*: split via artifact["data"]["diff"] (DOD-380-05)
        This is required so that per-port stable dedup keys can be computed
        (if a remote:winhost event has both port 3389 and ephemeral 49672,
        we must split them so the stable 3389 key is computed independently
        from the noise port — otherwise the content-blob key for the 2-port
        event still embeds 49672 and changes every poll cycle).
    """
    source = artifact.get("source", "")
    if source == "port_map_collector":
        diff = artifact.get("diff", [])
        if len(diff) <= 1:
            return [artifact]
        # Split into one artifact per diff entry. Each sub-artifact carries
        # the parent's _source_event_id (Spec #310, Design constraint D) so
        # the watermark can be computed per-originating-event downstream.
        return [
            {"source": source, "diff": [entry], "_source_event_id": artifact.get("_source_event_id")}
            for entry in diff
        ]

    elif source.startswith("remote:"):
        # Explode remote port-map diffs into per-port artifacts (DOD-380-05).
        # Each resulting artifact keeps source, host, and event_type but gets
        # a single-entry diff so _artifact_dedup_key can produce a stable key.
        data = artifact.get("data", {})
        if isinstance(data, dict) and "diff" in data:
            diff = data.get("diff", [])
            if len(diff) <= 1:
                return [artifact]
            host = artifact.get("host") or source[len("remote:"):]
            event_type = artifact.get("event_type", "port_snapshot")
            # Each sub-artifact carries the parent's _source_event_id (Spec
            # #310, Design constraint D) -- the remote:* branch built fresh
            # dicts here and previously dropped it.
            return [
                {
                    "source": source,
                    "host": host,
                    "event_type": event_type,
                    "data": {"diff": [entry]},
                    "_source_event_id": artifact.get("_source_event_id"),
                }
                for entry in diff
            ]
        return [artifact]

    else:
        return [artifact]


def _artifact_priority_rank(artifact: dict, key: str) -> int:
    """Deterministic, non-LLM severity rank used ONLY to order the per-run
    cap-selection loop in _analyze_job (Spec #310, Design constraint C).

    NEVER changes the STORED finding severity -- that remains the LLM output
    plus severity_rules.get_override_severity exactly as before this spec.
    This function only decides which artifacts spend the bounded
    PER_RUN_FINDING_CAP LLM calls first.

    0 = analyze first (highest priority) ... 3 = shed last (lowest priority).

      - port / remote-port artifacts (dedup key prefixed "port:" or
        "remote:"): severity_rules.get_override_severity(key), mapped
        critical/high -> 0, medium -> 1, low/baseline_ok -> 2; no override
        (None) -> default rank 1 (medium) -- every port artifact reaching
        this stage already has status != 'expected', i.e. already anomalous
        by definition, so "no override" does not mean "benign."
      - ai_activity / ai_activity_rt: rank 0 if secrets_path or
        cloud_mcp_egress is 1; rank 1 if only subagent_spawn or
        network_command is 1 (saliency already guarantees >= 1 flag set).
      - trivy: rank 0 if severity == "CRITICAL", else 1 ("HIGH" -- the only
        two values build_analyze_payload ever lets through).
      - anything else (unknown/forward-compat passthrough sources): rank 3
        (shed last-priority -- zero deterministic signal available).
    """
    source = artifact.get("source", "")

    if source == "port_map_collector" or source.startswith("remote:"):
        override = _severity_rules.get_override_severity(key)
        if override in ("critical", "high"):
            return 0
        if override == "medium":
            return 1
        if override in ("low", "baseline_ok"):
            return 2
        return 1  # no override -- already anomalous by definition, default medium

    if source in ("ai_activity", "ai_activity_rt") or (not source and "tool_name" in artifact):
        if artifact.get("secrets_path") == 1 or artifact.get("cloud_mcp_egress") == 1:
            return 0
        return 1

    if source == "trivy" or (not source and "cve_id" in artifact):
        return 0 if artifact.get("severity") == "CRITICAL" else 1

    return 3


def _analyze_job() -> None:
    """APScheduler job: analyze unanalyzed events, emit ONE finding PER NEW artifact.

    Chunked drain (Spec #310, Design constraints A/B): fetches a SQL-bounded
    batch of AT MOST _ANALYZE_SAMPLE_LIMIT events (WHERE id > last_id ORDER BY
    id ASC LIMIT _ANALYZE_SAMPLE_LIMIT, referenced by name here so tests can
    monkeypatch it) -- every FETCHED row is examined by build_analyze_payload
    in one single batched call, with NO further Python slice. Exploded
    artifacts are then sorted by a deterministic, non-LLM severity rank
    (_artifact_priority_rank) so the bounded PER_RUN_FINDING_CAP is spent on
    the MOST severe artifacts first, not ascending-id order.

    Watermark computation (Spec #310, Design constraint A -- replaces the
    prior "advance past ALL fetched events unconditionally" logic, the
    confirmed red-team bug where an event could be marked "analyzed" without
    ever having its artifact reach the LLM):
      1. If any artifact's analysis errored this run: watermark stays at
         last_id (unchanged existing error hold-back, Spec #286).
      2. Elif any artifact was DEFERRED this run (its cap slot lost to a
         higher-priority artifact): watermark = (the lowest deferred
         artifact's originating event id) - 1, so that event -- and every
         event at/after it -- is re-fetched and re-examined next cycle. A
         deferred artifact's originating event must NEVER be marked
         "analyzed."
      3. Else (every fetched event was fully examined and every surviving
         artifact reached a terminal state -- analyzed or deduped): watermark
         = the max FETCHED event id (unchanged existing behavior for the
         full-success case).

    DOD-44: analyze_events is called by the daemon.
    DOD-326-21: per_artifact test must pass.
    DOD-326-22: dedup test must pass.
    DOD-326-23: PER_RUN_FINDING_CAP defined.
    """
    import json as _json

    try:
        # Determine start id from settings
        last_id_str = _db.get_setting("last_analyzed_event_id", "0", BASTION_DB)
        last_id = int(last_id_str or "0")

        # Chunked drain (Spec #310, Design constraints A/B): SQL-bounded
        # fetch -- at most _ANALYZE_SAMPLE_LIMIT events. No post-fetch Python
        # slice: every row returned here is examined by build_analyze_payload
        # below, so an unbounded backlog drains across cycles instead of one
        # jump straight to the newest fetched id.
        conn = _db.get_connection(BASTION_DB)
        rows = conn.execute(
            """
            SELECT id, source, event_type, data, collected_at
            FROM events
            WHERE id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (last_id, _ANALYZE_SAMPLE_LIMIT),
        ).fetchall()
        conn.close()

        if not rows:
            logger.debug("_analyze_job: no new events to analyze (last_id=%d)", last_id)
            return

        all_events = [
            {
                "id": r[0],
                "source": r[1],
                "event_type": r[2],
                "data": r[3],
                "collected_at": r[4],
            }
            for r in rows
        ]
        max_event_id = all_events[-1]["id"]

        # Every FETCHED event is examined for saliency in ONE single batched
        # call (Spec #310 anti-pattern note: calling build_analyze_payload
        # once per event would reintroduce an N-shelled-out-call regression
        # via its per-invocation docker-snapshot / dpkg-verify caches).
        salient_events = _analyzer.build_analyze_payload(all_events)

        def _advance_watermark(new_id: int, n_total: int) -> None:
            c = _db.get_connection(BASTION_DB)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_analyzed_event_id', ?)",
                (str(new_id),),
            )
            c.commit()
            c.close()
            logger.info(
                "_analyze_job: watermark advanced to %d (batch of %d fetched events)",
                new_id, n_total,
            )

        logger.info(
            "_analyze_job: %d new events (ids %d-%d); %d salient after build_analyze_payload",
            len(all_events), all_events[0]["id"], max_event_id, len(salient_events),
        )

        # Explode multi-entry artifacts into one-per-entry for focused LLM
        # calls; every sub-artifact carries the originating event's id (Spec
        # #310, Design constraint D) for the deferred-event bookkeeping below.
        per_artifact: list[dict] = []
        for artifact in salient_events:
            per_artifact.extend(_explode_artifact(artifact))

        # Severity-ordered cap (Spec #310, Design constraint C): sort by a
        # deterministic, non-LLM rank (0 = highest priority) BEFORE the
        # dedup/cap loop below, so the bounded PER_RUN_FINDING_CAP is spent
        # on the most severe artifacts first. list.sort() is stable, and
        # per_artifact is already in ascending source-event-id order (built
        # by iterating all_events/salient_events in ASC id order above), so
        # ties keep their original id-ascending order automatically.
        per_artifact.sort(key=lambda a: _artifact_priority_rank(a, _artifact_dedup_key(a)))

        # Open archive DB connection for dedup checks
        arc_conn = _db.get_connection(ARCHIVE_DB)
        arc_conn.execute("PRAGMA journal_mode=WAL")

        now_ts = datetime.now(timezone.utc).isoformat()
        analyzed_count = 0
        deduped_count = 0
        # Spec #286 (1b-iii): tracks whether ANY artifact's analysis errored
        # this run, so the watermark can be held back rather than advanced
        # past an event that was never successfully analyzed.
        any_analysis_errored = False
        # Spec #310: originating event ids of every artifact that lost the
        # cap this run -- these events must NOT be marked "analyzed."
        deferred_event_ids: set[int] = set()

        for artifact in per_artifact:
            key = _artifact_dedup_key(artifact)
            source_event_id = artifact.get("_source_event_id")

            # Check dedup store — skip artifacts already flagged. A deduped
            # artifact IS a terminal state regardless of the cap below — it
            # does not defer its originating event.
            row = arc_conn.execute(
                "SELECT finding_id FROM flagged_artifacts WHERE key=?", (key,)
            ).fetchone()

            if row is not None:
                # Already analyzed — update last_seen and skip
                arc_conn.execute(
                    "UPDATE flagged_artifacts SET last_seen=? WHERE key=?",
                    (now_ts, key),
                )
                arc_conn.commit()
                deduped_count += 1
                logger.debug("_analyze_job: artifact already flagged (dedup), key=%s", key)
                continue

            if analyzed_count >= PER_RUN_FINDING_CAP:
                # Cap reached — this artifact (and its originating event) is
                # DEFERRED to the next run, never silently marked "analyzed"
                # (Spec #310, Design constraint A — the confirmed red-team
                # watermark bug this spec fixes).
                if source_event_id is not None:
                    deferred_event_ids.add(source_event_id)
                logger.info(
                    "_analyze_job: PER_RUN_FINDING_CAP=%d reached; deferring "
                    "artifact (key=%s, source_event_id=%s) to next run",
                    PER_RUN_FINDING_CAP, key, source_event_id,
                )
                continue

            # Deterministic severity override: check severity_rules BEFORE the
            # LLM call so the override can be passed in and applied before
            # storing — prevents LLM coin-flip from changing well-known classes
            # (e.g. RDP on all-interfaces is always "high") (DOD-380-10b).
            severity_override = _severity_rules.get_override_severity(key)

            # New artifact — analyze with a single-item payload so the LLM
            # names this one concrete artifact (proven sharp on single items).
            result = _analyzer.analyze_events(
                [artifact],
                archive_db=ARCHIVE_DB,
                severity_override=severity_override,
            )

            # Resilience gate (Spec #286, 1b-ii): an artifact whose Ollama
            # call errored (finding_error set, DOD-1-08) must NOT be recorded
            # in flagged_artifacts -- otherwise it is permanently deduped away
            # and never retried, the exact defect that poisoned findings
            # 3881-3888 during the Ollama/GPU outage. It also marks the run
            # so the watermark is held back below, not just skipped here.
            finding_error = result.get("finding_error")
            if finding_error is not None:
                any_analysis_errored = True
                logger.warning(
                    "_analyze_job: artifact analysis errored (key=%s): %s -- "
                    "not flagging, will retry next cycle",
                    key, finding_error,
                )
                continue

            # Record the artifact in flagged_artifacts with the new finding's id
            finding_id_row = arc_conn.execute(
                "SELECT id FROM findings ORDER BY id DESC LIMIT 1"
            ).fetchone()
            finding_id = finding_id_row[0] if finding_id_row else None

            arc_conn.execute(
                """
                INSERT OR IGNORE INTO flagged_artifacts(key, first_seen, last_seen, finding_id)
                VALUES (?, ?, ?, ?)
                """,
                (key, now_ts, now_ts, finding_id),
            )
            arc_conn.commit()

            analyzed_count += 1
            logger.info(
                "_analyze_job: new artifact analyzed (key=%s, finding_id=%s, obs=%s)",
                key, finding_id,
                str(result.get("observation", ""))[:120],
            )

        arc_conn.close()

        logger.info(
            "_analyze_job: run complete — %d new findings, %d deduped, %d total artifacts, "
            "%d deferred",
            analyzed_count, deduped_count, len(per_artifact), len(deferred_event_ids),
        )

        # Watermark computation (Spec #310, Design constraint A, step 8):
        #   1. any analysis errored this run -> hold at last_id (unchanged).
        #   2. elif any artifact deferred -> min(deferred_event_ids) - 1, so
        #      that event (and everything at/after it) is re-fetched next
        #      cycle -- never silently marked "analyzed".
        #   3. else -> max FETCHED event id (unchanged full-success case).
        if any_analysis_errored:
            logger.warning(
                "_analyze_job: an artifact analysis errored this run — "
                "holding watermark at %d (not advancing to %d) so the "
                "errored event(s) are retried next cycle",
                last_id, max_event_id,
            )
        elif deferred_event_ids:
            new_watermark = min(deferred_event_ids) - 1
            logger.info(
                "_analyze_job: %d artifact(s) deferred this run (cap=%d) — "
                "advancing watermark only to %d (not %d), so the deferred "
                "event(s) are re-fetched and re-examined next cycle",
                len(deferred_event_ids), PER_RUN_FINDING_CAP, new_watermark, max_event_id,
            )
            _advance_watermark(new_watermark, len(all_events))
        else:
            _advance_watermark(max_event_id, len(all_events))

    except Exception as exc:
        logger.error("_analyze_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Real-time tap drain job — reads spool written by bastion-tap.py hook
# Fires immediately on startup + every 10s (DOD-16, DOD-17, DOD-18, DOD-27)
# ---------------------------------------------------------------------------

# Maps a spool record's tool_name to the tool_input key classify_tool_event
# reads for that tool's dispatch branch (see classify.classify_tool_event).
# The tap spool (bastion-tap.py) stores only tool_name + the already-derived
# target_type/target_value -- never the raw tool_input dict (privacy: no raw
# command/file-path payload beyond what classify_tool_event itself derives).
# This lets _tap_drain_job reconstruct a minimal surrogate tool_input from
# target_value alone, so it can genuinely RECOMPUTE the four risk flags
# rather than merely re-reporting the spool line's own values (DOD-25).
_TOOL_INPUT_KEY_BY_TOOL = {
    "Bash": "command",
    "Read": "file_path",
    "Write": "file_path",
    "Edit": "file_path",
    "Agent": "subagent_type",
    "Task": "subagent_type",
    "TaskCreate": "subagent_type",
    "WebFetch": "url",
    "WebSearch": "query",
}


def _reconstruct_tool_input(tool_name: str, target_value: str) -> dict:
    """Build a surrogate tool_input dict from a spool record's tool_name/target_value.

    classify_tool_event dispatches on tool_name and reads a specific key out
    of tool_input (e.g. "command" for Bash). Since the spool never stores
    the raw tool_input, this reconstructs just enough of it for
    classify_tool_event to recompute target_type/target_value/flags purely
    from the spool's own target_value string.
    """
    key = _TOOL_INPUT_KEY_BY_TOOL.get(tool_name)
    if key is None:
        return {}
    return {key: target_value}


def _persist_tap_watermark(offset: int) -> None:
    """Persist the tap-drain byte-offset watermark to settings key 'tap_wm'.

    Read back at import time (see the _tap_wm module-level init above) so
    the watermark survives a daemon restart instead of resuming from 0 and
    re-ingesting already-drained lines (DOD-27).
    """
    conn = _db.get_connection(BASTION_DB)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES ('tap_wm', ?)",
        (str(offset),),
    )
    conn.commit()
    conn.close()


def _tap_drain_job() -> None:
    """APScheduler job: drain bastion-tap.py spool into bastion.db.

    Reads new JSONL lines from _TAP_SPOOL_PATH starting at the _tap_wm
    byte-offset watermark, RECOMPUTES the four risk flags for each line via
    classify.classify_tool_event (never trusting the spool line's own
    self-reported flags), inserts each valid line into the events table
    with source='ai_activity_rt', then advances and persists the watermark.

    Hardened per Spec #309 (red-team remediation 1/N):
      - Bounded read: at most _TAP_MAX_DRAIN_BYTES per tick, and only
        COMPLETE lines are processed -- a trailing partial line (the read
        may be cut off mid-line at the byte cap) is retried next tick
        (DOD-26/28).
      - A pathologically oversized spool (> _TAP_FORCE_TRUNCATE_BYTES) is
        force-truncated rather than fully read (DOD-26/28).
      - The watermark is persisted to settings (key 'tap_wm') on every
        successful tick, so it survives a daemon restart (DOD-27).
      - The spool file is chmod 0600 and its parent dir 0700 on every tick,
        since it is written by a separate hook process (DOD-29).

    Interval: <= 10 s (DOD-18). Fail-silent on missing spool (pre-first-hook
    invocation) so the daemon starts cleanly before any hook fires.

    DOD-16: _tap_drain_job referenced >= 2 times in daemon.py (def + add_job)
    DOD-17: _TAP_SPOOL_PATH referenced in this function
    DOD-18: IntervalTrigger(seconds=10) in the scheduler registration below
    DOD-19: inserts rows with source='ai_activity_rt'
    DOD-25: recomputes risk flags via classify.classify_tool_event
    DOD-26/28: bounded read + force-truncate
    DOD-27: watermark persisted in settings (tap_wm), survives restart
    DOD-29: spool chmod 0600 / parent dir chmod 0700
    """
    global _tap_wm
    import json as _json

    spool = _TAP_SPOOL_PATH
    if not spool.exists():
        return  # spool not created yet — no hook has fired

    try:
        # Tighten permissions every tick — the spool is written by a
        # separate hook process (bastion-tap.py) (DOD-29).
        try:
            spool.chmod(0o600)
            spool.parent.chmod(0o700)
        except OSError as exc:
            logger.warning("_tap_drain_job: chmod failed: %s", exc)

        spool_size = spool.stat().st_size

        # Force-truncate a pathologically oversized spool (DOD-26/28).
        if spool_size > _TAP_FORCE_TRUNCATE_BYTES:
            logger.warning(
                "_tap_drain_job: spool %d bytes exceeds force-truncate cap "
                "%d bytes — truncating and resetting watermark",
                spool_size, _TAP_FORCE_TRUNCATE_BYTES,
            )
            with spool.open("w", encoding="utf-8") as f:
                f.write("")
            _tap_wm = 0
            _persist_tap_watermark(0)
            return

        with spool.open("rb") as f:
            f.seek(_tap_wm)
            raw = f.read(_TAP_MAX_DRAIN_BYTES)  # bounded read (DOD-26/28)

        if not raw:
            return  # nothing new since last drain

        # Only complete lines are processed this tick — the bounded read may
        # cut off mid-line at the byte cap; the trailing partial line is
        # retried next tick (DOD-28).
        last_newline = raw.rfind(b"\n")
        if last_newline == -1:
            return  # no complete line yet within this bounded chunk

        complete_chunk = raw[: last_newline + 1]
        new_offset = _tap_wm + len(complete_chunk)

        text = complete_chunk.decode("utf-8", errors="replace")
        lines = text.split("\n")

        batch: list[tuple[str, str, str]] = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                data = _json.loads(line)
            except (ValueError, _json.JSONDecodeError):
                continue  # skip malformed lines rather than fail the whole batch

            # RECOMPUTE the four risk flags — never trust the spool line's
            # own self-reported values (DOD-25).
            tool_name = str(data.get("tool_name", ""))
            target_value = str(data.get("target_value", ""))
            tool_input = _reconstruct_tool_input(tool_name, target_value)
            classification = classify.classify_tool_event(tool_name, tool_input)
            data["target_type"] = classification["target_type"]
            data["target_value"] = classification["target_value"]
            data["cloud_mcp_egress"] = classification["cloud_mcp_egress"]
            data["secrets_path"] = classification["secrets_path"]
            data["subagent_spawn"] = classification["subagent_spawn"]
            data["network_command"] = classification["network_command"]

            batch.append(("ai_activity_rt", "tool_use", _json.dumps(data)))

        if batch:
            conn = _db.get_connection(BASTION_DB)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executemany(
                "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
                batch,
            )
            conn.commit()
            conn.close()
            logger.info(
                "_tap_drain_job: drained %d ai_activity_rt events from spool", len(batch)
            )

        # Advance + persist watermark past all consumed bytes (DOD-27).
        _tap_wm = new_offset
        _persist_tap_watermark(new_offset)

    except Exception as exc:
        logger.error("_tap_drain_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# AI-activity collector job — tails ~/.claude/projects/**/*.jsonl (DOD-3, DOD-15)
# Fires immediately on startup + every ai_collector_interval_seconds (default 300s).
# ---------------------------------------------------------------------------

def _ai_collect_job() -> None:
    """APScheduler job: collect Claude Code AI-activity events from transcripts.

    Calls ai_collector.collect_ai_activity() which incrementally tails
    ~/.claude/projects/**/*.jsonl using per-file watermarks. Resulting
    ai_activity events flow into _analyze_job on the next analyze cycle.

    DOD-3: _ai_collect_job referenced >= 2 times in daemon.py
    DOD-15: ai_collector imported and used here
    """
    try:
        n = _ai_collector.collect_ai_activity(BASTION_DB)
        logger.info("_ai_collect_job: wrote %d ai_activity events", n)
    except Exception as exc:
        logger.error("_ai_collect_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Authorization-tap collector job — trust engine Phase 2 (Spec #305).
# Fires immediately on startup + every authtap_collector_interval_seconds
# (default 300s). Ingests real authorization EVENTS (dpkg installs/upgrades,
# sudo commands) from /var/log/dpkg.log and /var/log/auth.log into the
# trust_events table, feeding provenance.resolve_provenance's trust-event
# corroboration source.
# ---------------------------------------------------------------------------

def _authtap_collect_job() -> None:
    """APScheduler job: collect authorization-tap trust_events from logs.

    Calls authtap.collect_authorization_events() which incrementally tails
    /var/log/dpkg.log and /var/log/auth.log using per-file byte-offset
    watermarks. Resulting trust_events rows corroborate
    provenance.resolve_provenance's operator_authorized tier (Spec #305).
    """
    try:
        n = authtap.collect_authorization_events(BASTION_DB)
        logger.info("_authtap_collect_job: wrote %d trust_events row(s)", n)
    except Exception as exc:
        logger.error("_authtap_collect_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Trivy CVE-scan collector job — scans running container images daily (DOD-14, DOD-16)
# Fires immediately on daemon startup + every trivy_collector_interval_seconds (>= 86400s).
# Sequential per-image scanning; per-image timeout prevents one large image from
# blocking the job indefinitely. Failures are isolated per image (non-fatal).
# ---------------------------------------------------------------------------

def _trivy_collect_job() -> None:
    """APScheduler job: scan running container images for fixable HIGH/CRITICAL CVEs.

    Calls trivy_collector.collect_trivy_findings which enumerates images from
    docker ps and scans each with the local Trivy binary. Only HIGH/CRITICAL
    CVEs with a non-empty FixedVersion are stored (salient + actionable only).

    Interval: trivy_collector_interval_seconds (default >= 86400s / 1 day).
    Fires immediately on daemon startup via next_run_time=datetime.now(timezone.utc).

    DOD-14: _trivy_collect_job referenced >= 2 times in daemon.py
    DOD-16: trivy_collector_interval_seconds read from settings (see main() below)
    """
    try:
        n = _trivy_collector.collect_trivy_findings(BASTION_DB)
        logger.info("_trivy_collect_job: wrote %d trivy CVE finding(s)", n)
    except Exception as exc:
        logger.error("_trivy_collect_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Events-retention prune job (Spec #310) — bounds the unbounded `events`
# table by deleting rows that are BOTH already-analyzed (id <
# last_analyzed_event_id) AND older than events_retention_days. Mirrors
# _trivy_collect_job's error-guarded shape; fires immediately on startup +
# every events_prune_interval_seconds (default daily, like the Trivy job).
# ---------------------------------------------------------------------------

def _events_prune_job() -> None:
    """APScheduler job: prune aged, already-analyzed rows from bastion.db's events table.

    Calls db.prune_aged_events (Spec #310, Design constraint E), which never
    raises and only ever deletes rows with id < last_analyzed_event_id AND
    collected_at older than events_retention_days -- never an unanalyzed row.
    """
    try:
        n = _db.prune_aged_events(BASTION_DB)
        logger.info("_events_prune_job: pruned %d aged events row(s)", n)
    except Exception as exc:
        logger.error("_events_prune_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Remote collector pull job — polls configured remote host over Tailnet (DOD-255-4)
# Fires every remote_collector_interval_seconds (default 300s).
# DISABLED BY DEFAULT: remote_collector_enabled must be '1' to run.
# Constitution Article X preserved: daemon stays loopback-only; this job only
# makes OUTBOUND connections, never opens a new listen socket.
# ---------------------------------------------------------------------------

def _remote_pull_job() -> None:
    """APScheduler job: pull events from one or more remote Tailnet spool endpoints.

    Multi-host path (Spec #271): when remote_collector_targets is a non-empty JSON
    array of {host, url, token} dicts, iterates each target with per-host
    fail-closed exception handling so one unreachable host cannot block the others.

    Backward-compat single-host path: when remote_collector_targets is empty or
    unset, falls back to remote_collector_host / remote_collector_url /
    remote_collector_token unchanged.  The targets list takes full precedence —
    the old single-host config is NOT also polled when targets is non-empty.

    If disabled (enabled != '1'), logs and returns immediately.
    DOD-255-4: _remote_pull_job referenced >= 2 times in daemon.py
    """
    import json as _json

    enabled = _db.get_setting("remote_collector_enabled", "0", BASTION_DB)
    if str(enabled).strip() != "1":
        logger.debug("_remote_pull_job: remote_collector_enabled=%r, skipping", enabled)
        return

    # Parse remote_collector_targets; treat malformed JSON as empty (fail-safe).
    targets_raw = (_db.get_setting("remote_collector_targets", "[]", BASTION_DB) or "[]").strip()
    try:
        targets = _json.loads(targets_raw)
        if not isinstance(targets, list):
            logger.warning(
                "_remote_pull_job: remote_collector_targets is not a JSON array; treating as empty"
            )
            targets = []
    except (ValueError, _json.JSONDecodeError):
        logger.warning(
            "_remote_pull_job: remote_collector_targets is malformed JSON; treating as empty"
        )
        targets = []

    if targets:
        # Multi-host path: iterate each target dict {host, url, token}
        for target in targets:
            t_host = (target.get("host") or "").strip()
            t_endpoint = (target.get("url") or "").strip()
            t_token = (target.get("token") or "").strip()
            if not t_host or not t_endpoint:
                logger.warning(
                    "_remote_pull_job: skipping target with missing host or url: %r", target
                )
                continue
            try:
                raw = _remote_collector.fetch_remote_events(t_host, t_endpoint, t_token)
                n = _remote_collector.ingest_remote_events(BASTION_DB, t_host, raw)
                logger.info("_remote_pull_job: ingested %d event(s) from %s", n, t_host)
            except Exception as exc:
                # Fail-closed per host: log and continue to next target
                logger.warning("_remote_pull_job: failed for target %r: %s", t_host, exc)
        return

    # Backward-compat single-host path (unchanged from pre-Spec-271)
    host = (_db.get_setting("remote_collector_host", "", BASTION_DB) or "").strip()
    endpoint = (_db.get_setting("remote_collector_url", "", BASTION_DB) or "").strip()
    token = (_db.get_setting("remote_collector_token", "", BASTION_DB) or "").strip()

    if not host or not endpoint:
        logger.warning(
            "_remote_pull_job: remote_collector_host or remote_collector_url not configured; skipping"
        )
        return

    try:
        raw = _remote_collector.fetch_remote_events(host, endpoint, token)
        n = _remote_collector.ingest_remote_events(BASTION_DB, host, raw)
        logger.info("_remote_pull_job: ingested %d event(s) from %s", n, host)
    except Exception as exc:
        # Fail-closed: log and skip; never propagate to other jobs
        logger.warning("_remote_pull_job: failed for host %r: %s", host, exc)


# ---------------------------------------------------------------------------
# SIGTERM handling — clean shutdown (DOD-16: exit code 0)
# ---------------------------------------------------------------------------
_shutdown_event = threading.Event()


def _handle_sigterm(signum, frame):
    """Set shutdown event on SIGTERM. Main thread unblocks and exits cleanly."""
    logger.info("SIGTERM received — initiating clean shutdown")
    _shutdown_event.set()


def _run_server(flask_app, host: str, port: int) -> None:
    """Start Werkzeug server in daemon thread; block main thread on shutdown event.

    On shutdown: stop scheduler, stop HTTP server, sys.exit(0).
    DOD-16: exits 0 on SIGTERM.
    DOD-30 (Spec #309, WSGI robustness): threaded=True so one slow client
    cannot block other requests; a bounded per-connection socket read
    timeout on the request handler prevents a stalled/slow-loris client
    from wedging a worker thread indefinitely.
    """
    import werkzeug.serving

    class _TimeoutWSGIRequestHandler(werkzeug.serving.WSGIRequestHandler):
        """Request handler with a bounded socket read timeout (DOD-30)."""

        timeout = 30  # seconds

    server = werkzeug.serving.make_server(
        host, port, flask_app, threaded=True, request_handler=_TimeoutWSGIRequestHandler
    )
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    logger.info("HTTP server started on %s:%d", host, port)

    # Poll with short timeout so Python signal handlers fire between waits.
    # Infinite Event.wait() can block signal delivery on some platforms.
    while not _shutdown_event.is_set():
        _shutdown_event.wait(timeout=0.5)

    logger.info("Shutdown event — stopping APScheduler")
    _scheduler.shutdown(wait=False)
    logger.info("APScheduler stopped — stopping HTTP server")
    server.shutdown()
    logger.info("HTTP server stopped — exiting 0")
    sys.exit(0)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Bastion security intelligence daemon")
    parser.add_argument(
        "--init-only",
        action="store_true",
        help="Initialize databases and exit 0. Does not start HTTP server.",
    )
    args = parser.parse_args()

    # Always init DBs (idempotent) — DOD-10
    _db.init_bastion_db(BASTION_DB)
    _db.init_archive_db(ARCHIVE_DB)

    if args.init_only:
        logger.info("--init-only: bastion.db and bastion-archive.db ready, exiting 0")
        sys.exit(0)

    # Full daemon mode
    global _VERSION, _start_time
    _start_time = time.time()

    # Start scheduler
    _scheduler.start()
    logger.info("APScheduler started")

    # Register collector job — fires immediately on startup (next_run_time=now)
    # DOD-28: ensures at least one port_map_collector event within 65s of start
    _scheduler.add_job(
        _collect_job,
        trigger=IntervalTrigger(seconds=60),
        id="collect_job",
        name="Port-map collector",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info("Registered collect_job (interval=60s, fires immediately)")

    # Register SIGTERM handler before binding port
    signal.signal(signal.SIGTERM, _handle_sigterm)
    logger.info("SIGTERM handler registered")

    # Register analyzer job — fires every 120s, analyzes unanalyzed events (DOD-44)
    _scheduler.add_job(
        _analyze_job,
        trigger=IntervalTrigger(seconds=_ANALYZE_INTERVAL_SECONDS),
        id="analyze_job",
        name="Analyzer — port-map events",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info("Registered analyze_job (interval=%ds, fires immediately)", _ANALYZE_INTERVAL_SECONDS)

    # Register AI-activity collector job — fires immediately + every 300s (DOD-3, DOD-6)
    ai_collector_interval = int(
        _db.get_setting("ai_collector_interval_seconds", "300", BASTION_DB) or "300"
    )
    _scheduler.add_job(_ai_collect_job, trigger=IntervalTrigger(seconds=ai_collector_interval), id="ai_collect_job", name="AI-activity collector", replace_existing=True, next_run_time=datetime.now(timezone.utc))
    logger.info("Registered ai_collect_job (interval=%ds, fires immediately)", ai_collector_interval)

    # Register authorization-tap collector job — fires immediately + every
    # authtap_collector_interval_seconds (default 300s). Always-on (no
    # enabled toggle): local log reads only, no network egress, no privilege
    # escalation (Spec #305).
    authtap_interval = int(
        _db.get_setting("authtap_collector_interval_seconds", "300", BASTION_DB) or "300"
    )
    _scheduler.add_job(
        _authtap_collect_job,
        trigger=IntervalTrigger(seconds=authtap_interval),
        id="authtap_collect_job",
        name="Authorization-tap collector",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info(
        "Registered authtap_collect_job (interval=%ds, fires immediately)", authtap_interval
    )

    # Register real-time tap drain job — drains bastion-tap.py spool every 10s (DOD-16, DOD-18)
    _scheduler.add_job(
        _tap_drain_job,
        trigger=IntervalTrigger(seconds=10),
        id="tap_drain_job",
        name="Real-time tap drain",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info("Registered tap_drain_job (interval=10s, fires immediately)")

    # Register Trivy CVE-scan collector job — fires immediately + every trivy_collector_interval_seconds
    # Default interval is 86400s (1 day): daily scan is sufficient for CVE churn rate.
    trivy_interval = int(
        _db.get_setting("trivy_collector_interval_seconds", "86400", BASTION_DB) or "86400"
    )
    _scheduler.add_job(
        _trivy_collect_job,
        trigger=IntervalTrigger(seconds=trivy_interval),
        id="trivy_collect_job",
        name="Trivy container-scan collector",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info(
        "Registered trivy_collect_job (interval=%ds, fires immediately)", trivy_interval
    )

    # Register events-retention prune job (Spec #310) — fires immediately +
    # every events_prune_interval_seconds (default 86400s / daily), mirroring
    # the Trivy collector job's daily cadence.
    events_prune_interval = int(
        _db.get_setting("events_prune_interval_seconds", "86400", BASTION_DB) or "86400"
    )
    _scheduler.add_job(
        _events_prune_job,
        trigger=IntervalTrigger(seconds=events_prune_interval),
        id="events_prune_job",
        name="Events retention prune",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info(
        "Registered events_prune_job (interval=%ds, fires immediately)", events_prune_interval
    )

    # Register remote collector pull job — DISABLED BY DEFAULT (remote_collector_enabled=0)
    # Constitution Article X preserved: daemon bind stays 127.0.0.1; this job only
    # makes outbound connections to configured remote Tailnet hosts (DOD-255-4).
    remote_interval = int(
        _db.get_setting("remote_collector_interval_seconds", "300", BASTION_DB) or "300"
    )
    _scheduler.add_job(
        _remote_pull_job,
        trigger=IntervalTrigger(seconds=remote_interval),
        id="remote_pull_job",
        name="Remote collector pull",
        replace_existing=True,
        next_run_time=datetime.now(timezone.utc),
    )
    logger.info(
        "Registered remote_pull_job (interval=%ds, disabled by default)", remote_interval
    )

    # Bind to loopback only (DOD-13, DOD-14 — never 0.0.0.0)
    # BASTION_PORT env var overrides settings (DOD-11/DOD-16: env-safe isolation)
    port_env = os.environ.get("BASTION_PORT")
    if port_env:
        port = int(port_env)
        logger.info("BASTION_PORT env override: binding on port %d", port)
    else:
        port = int(_db.get_setting("health_port", "5007", BASTION_DB) or "5007")
    logger.info("Binding HTTP server on 127.0.0.1:%d", port)

    _run_server(app, "127.0.0.1", port)


if __name__ == "__main__":
    main()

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
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from flask import Flask, jsonify, request
from flask_cors import CORS
from prometheus_client import CollectorRegistry, Gauge, generate_latest, CONTENT_TYPE_LATEST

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
_tap_wm: int = 0  # byte-offset watermark into _TAP_SPOOL_PATH (tap_wm)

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
CORS(app)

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
        conn = sqlite3.connect(str(BASTION_DB))
        n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        conn.close()
        _gauge_events_total.set(n_events)
    except Exception as exc:
        logger.warning("metrics: bastion.db read failed: %s", exc)

    try:
        conn = sqlite3.connect(str(ARCHIVE_DB))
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

    DOD-19: endpoint receives payload from writer.py
    """
    body = request.get_json(force=True, silent=True)
    if body is None:
        return jsonify({"error": "malformed JSON"}), 400
    if not isinstance(body, list):
        return jsonify({"error": "payload must be a JSON array"}), 400

    import json as _json
    written = 0
    try:
        conn = sqlite3.connect(str(BASTION_DB))
        conn.execute("PRAGMA journal_mode=WAL")
        for item in body:
            data = _json.dumps(item)
            source = item.get("source", "writer") if isinstance(item, dict) else "writer"
            event_type = item.get("event_type", "finding") if isinstance(item, dict) else "finding"
            conn.execute(
                "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
                (source, event_type, data),
            )
            written += 1
        conn.commit()
        conn.close()
    except Exception as exc:
        logger.error("findings: DB write failed: %s", exc)
        return jsonify({"error": "internal error"}), 500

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
        # Split into one artifact per diff entry
        return [{"source": source, "diff": [entry]} for entry in diff]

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
            return [
                {
                    "source": source,
                    "host": host,
                    "event_type": event_type,
                    "data": {"diff": [entry]},
                }
                for entry in diff
            ]
        return [artifact]

    else:
        return [artifact]


def _analyze_job() -> None:
    """APScheduler job: analyze unanalyzed events, emit ONE finding PER NEW artifact.

    Fetches ALL events with id > last_analyzed_event_id.  Samples the first
    _ANALYZE_SAMPLE_LIMIT for build_analyze_payload, then iterates salient
    artifacts and emits one LLM call per NEW artifact (deduped via
    flagged_artifacts in bastion-archive.db).

    Watermark advancement strategy:
      - Watermark advances past ALL fetched events regardless of how many
        artifacts were analyzed.  This prevents event re-processing on the
        next cycle, even for artifacts that were capped (PER_RUN_FINDING_CAP)
        or already flagged (deduped).
      - Rationale: deferred artifacts (beyond the cap) are already stored in
        flagged_artifacts on the next run if they were seen before; truly new
        artifacts beyond the cap will remain unanalyzed but will be seen next
        run when they reappear as NEW events (or not at all if they have gone
        away).  This avoids an infinite loop where a large spike keeps the
        watermark from advancing.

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

        # Fetch ALL unanalyzed events (no LIMIT — we advance past all of them)
        conn = sqlite3.connect(str(BASTION_DB))
        rows = conn.execute(
            """
            SELECT id, source, event_type, data, collected_at
            FROM events
            WHERE id > ?
            ORDER BY id ASC
            """,
            (last_id,),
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

        # Sample for build_analyze_payload; watermark advances past ALL events
        sample_events = all_events[:_ANALYZE_SAMPLE_LIMIT]

        # Filter to salient signals only — drop expected ports and clean AI-activity.
        salient_events = _analyzer.build_analyze_payload(sample_events)

        # Advance watermark past ALL events regardless of what we analyze —
        # this prevents re-processing on the next cycle (see docstring).
        def _advance_watermark(max_id: int, n_total: int) -> None:
            c = sqlite3.connect(str(BASTION_DB))
            c.execute("PRAGMA journal_mode=WAL")
            c.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_analyzed_event_id', ?)",
                (str(max_id),),
            )
            c.commit()
            c.close()
            logger.info(
                "_analyze_job: watermark advanced to %d (past %d events)",
                max_id, n_total,
            )

        if not salient_events:
            logger.debug("_analyze_job: no salient events in sample; skipping LLM call")
            _advance_watermark(max_event_id, len(all_events))
            return

        logger.info(
            "_analyze_job: %d new events (ids %d-%d); %d salient after build_analyze_payload",
            len(all_events), all_events[0]["id"], max_event_id, len(salient_events),
        )

        # Explode multi-entry artifacts into one-per-entry for focused LLM calls
        per_artifact: list[dict] = []
        for artifact in salient_events:
            per_artifact.extend(_explode_artifact(artifact))

        # Open archive DB connection for dedup checks
        arc_conn = sqlite3.connect(str(ARCHIVE_DB))
        arc_conn.execute("PRAGMA journal_mode=WAL")

        now_ts = datetime.now(timezone.utc).isoformat()
        analyzed_count = 0
        deduped_count = 0
        # Spec #286 (1b-iii): tracks whether ANY artifact's analysis errored
        # this run, so the watermark can be held back rather than advanced
        # past an event that was never successfully analyzed.
        any_analysis_errored = False

        for artifact in per_artifact:
            key = _artifact_dedup_key(artifact)

            # Check dedup store — skip artifacts already flagged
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
                # Cap exceeded — log and skip remaining new artifacts this run
                logger.info(
                    "_analyze_job: PER_RUN_FINDING_CAP=%d reached; "
                    "deferring remaining new artifacts to next run",
                    PER_RUN_FINDING_CAP,
                )
                break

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
            "_analyze_job: run complete — %d new findings, %d deduped, %d total artifacts",
            analyzed_count, deduped_count, len(per_artifact),
        )

        # Advance watermark past ALL events (not just the sample) — prevents
        # re-analysis on the next run even for un-analyzed artifacts (see docstring).
        # EXCEPT: if any artifact's analysis errored this run (Spec #286,
        # 1b-iii), hold the watermark where it was so the errored event(s)
        # are re-fetched and retried on the next 120s cycle instead of being
        # silently skipped forever (the findings 3881-3888 outage defect).
        if any_analysis_errored:
            logger.warning(
                "_analyze_job: an artifact analysis errored this run — "
                "holding watermark at %d (not advancing to %d) so the "
                "errored event(s) are retried next cycle",
                last_id, max_event_id,
            )
        else:
            _advance_watermark(max_event_id, len(all_events))

    except Exception as exc:
        logger.error("_analyze_job: failed: %s", exc)


# ---------------------------------------------------------------------------
# Real-time tap drain job — reads spool written by bastion-tap.py hook
# Fires immediately on startup + every 10s (DOD-16, DOD-17, DOD-18, DOD-27)
# ---------------------------------------------------------------------------

def _tap_drain_job() -> None:
    """APScheduler job: drain bastion-tap.py spool into bastion.db.

    Reads new JSONL lines from _TAP_SPOOL_PATH starting at the _tap_wm
    byte-offset watermark, inserts each valid line into the events table
    with source='ai_activity_rt', then advances the watermark.

    Interval: <= 10 s (DOD-18). Fail-silent on missing spool (pre-first-hook
    invocation) so the daemon starts cleanly before any hook fires.

    DOD-16: _tap_drain_job referenced >= 2 times in daemon.py (def + add_job)
    DOD-17: _TAP_SPOOL_PATH referenced in this function
    DOD-18: IntervalTrigger(seconds=10) in the scheduler registration below
    DOD-19: inserts rows with source='ai_activity_rt'
    DOD-27: _tap_wm watermark variable advanced after successful DB write
    """
    global _tap_wm
    import json as _json

    spool = _TAP_SPOOL_PATH
    if not spool.exists():
        return  # spool not created yet — no hook has fired

    try:
        with spool.open("rb") as f:
            f.seek(_tap_wm)
            raw = f.read()
            new_offset = _tap_wm + len(raw)

        if not raw:
            return  # nothing new since last drain

        text = raw.decode("utf-8", errors="replace")
        lines = text.split("\n")

        batch: list[tuple[str, str, str]] = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                data = _json.loads(line)
                batch.append(("ai_activity_rt", "tool_use", _json.dumps(data)))
            except (ValueError, _json.JSONDecodeError):
                continue  # skip malformed lines rather than fail the whole batch

        if batch:
            conn = sqlite3.connect(str(BASTION_DB))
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

        # Advance watermark past all consumed bytes (tap_wm DOD-27)
        _tap_wm = new_offset

        # Compact spool if it has grown large: reset file and watermark to 0
        if _tap_wm > 1_000_000:
            try:
                with spool.open("w", encoding="utf-8") as f:
                    f.write("")
                _tap_wm = 0
                logger.info("_tap_drain_job: spool compacted (was >1MB)")
            except OSError as exc:
                logger.warning("_tap_drain_job: spool compact failed: %s", exc)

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
    """
    import werkzeug.serving

    server = werkzeug.serving.make_server(host, port, flask_app)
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

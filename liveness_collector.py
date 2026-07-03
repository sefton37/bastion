#!/usr/bin/env python3
"""
liveness_collector.py — Bastion liveness pillar (deterministic).

Replaces the retired `hermes-health-check` Hermes cron job (2026-07-03). Checks
that critical services are running and the host has disk headroom, and writes
Bastion findings for anything unhealthy. Healthy checks are silent (no finding
= no digest line = no email), matching Constitution Article VII.

WHY DETERMINISTIC (writes findings directly, not events → analyzer):
The normal pillar path is collector → events → Ollama analyzer → findings. For
LIVENESS that dependency is wrong: the moment you most need "hermes-gateway is
down" is exactly when other things (possibly Ollama itself) are broken. So this
collector writes OBSERVED findings straight to bastion-archive.db. That does NOT
violate the Constitution's grounding rule — the evidence IS the raw systemctl /
df output, so basis=OBSERVED is literally true (no model speculation involved).
The findings then ride the existing digest.py email unchanged.

Edge-triggered: a problem is reported ONCE (deduped via flagged_artifacts.key).
When the problem clears, its key is removed so a future recurrence re-alerts.

HARD CONSTRAINTS (match trivy_collector.py):
  - ADVISE-ONLY: read-only probes; never start/stop/restart anything.
  - LOCAL-ONLY: subprocess to systemctl/df only; no network, no cloud LLM.
  - subprocess.run only.

Usage:
    .venv/bin/python3 liveness_collector.py            # emit findings for problems
    .venv/bin/python3 liveness_collector.py --dry-run  # print, write nothing
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths — env-overridable via BASTION_BASE_DIR (used in tests), like digest.py
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

# Deterministic provenance stamps (the findings schema requires both NOT NULL).
_MODEL_TAG = "deterministic:liveness"
_PROMPT_VERSION = "liveness-v0"

# ---------------------------------------------------------------------------
# What "critical" means on this host. (scope, unit) — scope is "user"|"system".
# Curated: services whose SILENT death has outsized blast radius.
#   hermes-gateway — delivers the daily briefing (incl. security alerts) + Freya
#   signal-cli     — Freya's Signal channel
#   bastion        — Bastion's own daemon (this timer runs independently of it)
#   portfolio-chat — the public contact form (system-scoped)
# Edit this list to widen coverage.
# ---------------------------------------------------------------------------
CRITICAL_SERVICES: tuple[tuple[str, str], ...] = (
    ("user", "hermes-gateway.service"),
    ("user", "signal-cli.service"),
    ("user", "bastion.service"),
    ("system", "portfolio-chat.service"),
)

# Disk mounts to watch and thresholds (percent used).
DISK_MOUNTS: tuple[str, ...] = ("/", "/home")
_DISK_CRITICAL_PCT = 90
_DISK_WARNING_PCT = 80

# A service is healthy when ActiveState is one of these.
_HEALTHY_ACTIVE_STATES = frozenset({"active", "activating"})
# Crash-loop threshold: NRestarts above this is flagged even if currently active.
_MAX_RESTARTS = 5


# ---------------------------------------------------------------------------
# Deterministic probes (read-only)
# ---------------------------------------------------------------------------

def _systemctl_show(scope: str, unit: str) -> dict[str, str]:
    """Return selected systemd properties for a unit, or {} on error.

    Uses `systemctl [--user] show` — read-only, never mutates the unit.
    """
    cmd = ["systemctl"]
    if scope == "user":
        cmd.append("--user")
    cmd += [
        "show", unit,
        "--property=LoadState,ActiveState,SubState,Result,NRestarts",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("_systemctl_show(%s/%s) failed: %s", scope, unit, exc)
        return {}
    props: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            props[k] = v
    return props


def check_service(scope: str, unit: str) -> dict | None:
    """Return an unhealthy-signal dict for a service, or None if healthy.

    Healthy = LoadState=loaded AND ActiveState in {active, activating} AND
    NRestarts <= _MAX_RESTARTS. A unit that is not-found is skipped (None):
    it is not installed on this host, not an outage.
    """
    props = _systemctl_show(scope, unit)
    load_state = props.get("LoadState", "")
    if not props or load_state == "not-found":
        # Unknown / not installed here — don't manufacture an alert.
        return None

    active = props.get("ActiveState", "unknown")
    substate = props.get("SubState", "")
    result = props.get("Result", "")
    try:
        nrestarts = int(props.get("NRestarts", "0") or "0")
    except ValueError:
        nrestarts = 0

    down = active not in _HEALTHY_ACTIVE_STATES
    crash_loop = nrestarts > _MAX_RESTARTS
    if not down and not crash_loop:
        return None

    key = f"liveness:service-down:{scope}:{unit}"
    if down:
        observation = f"Critical service {unit} ({scope}) is {active}/{substate} — not running."
        severity = "high"
    else:  # crash_loop
        observation = f"Critical service {unit} ({scope}) restarted {nrestarts} times — crash loop."
        severity = "high"

    scope_flag = "--user " if scope == "user" else ""
    return {
        "key": key,
        "observation": observation,
        "severity": severity,
        "evidence": (
            f"systemctl {scope_flag}show {unit}: "
            f"LoadState={load_state} ActiveState={active} SubState={substate} "
            f"Result={result} NRestarts={nrestarts}"
        ),
        "recommendation": (
            f"Check `journalctl {scope_flag}-u {unit}` then "
            f"`systemctl {scope_flag}restart {unit}`."
        ),
    }


def check_disk(mount: str) -> dict | None:
    """Return an unhealthy-signal dict for a mount over threshold, or None."""
    try:
        usage = shutil.disk_usage(mount)
    except OSError as exc:
        logger.warning("check_disk(%s) failed: %s", mount, exc)
        return None
    pct = round(usage.used / usage.total * 100) if usage.total else 0
    if pct < _DISK_WARNING_PCT:
        return None
    severity = "high" if pct >= _DISK_CRITICAL_PCT else "medium"
    free_gb = usage.free / (1024 ** 3)
    return {
        "key": f"liveness:disk:{mount}",
        "observation": f"Disk {mount} is {pct}% full ({free_gb:.1f} GB free).",
        "severity": severity,
        "evidence": f"disk_usage({mount}): total={usage.total} used={usage.used} free={usage.free} pct={pct}",
        "recommendation": f"Free space on {mount} (largest offenders: `du -xh {mount} | sort -h | tail`).",
    }


def gather_signals() -> list[dict]:
    """Run every probe and return the list of current unhealthy signals."""
    signals: list[dict] = []
    for scope, unit in CRITICAL_SERVICES:
        sig = check_service(scope, unit)
        if sig:
            signals.append(sig)
    for mount in DISK_MOUNTS:
        sig = check_disk(mount)
        if sig:
            signals.append(sig)
    return signals


# ---------------------------------------------------------------------------
# Finding emission (deterministic, direct to bastion-archive.db)
# ---------------------------------------------------------------------------

def _existing_liveness_keys(conn: sqlite3.Connection) -> set[str]:
    """All flagged_artifacts keys currently owned by this pillar."""
    rows = conn.execute(
        "SELECT key FROM flagged_artifacts WHERE key LIKE 'liveness:%'"
    ).fetchall()
    return {r[0] for r in rows}


def _emit_finding(conn: sqlite3.Connection, sig: dict) -> None:
    """Insert a deterministic OBSERVED finding + its flagged_artifacts row."""
    cur = conn.execute(
        """
        INSERT INTO findings (
            observation, evidence, basis, confidence, severity,
            matches_baseline, recommendation,
            prompt_template_version, model_tag, raw_json, finding_error
        ) VALUES (?, ?, 'OBSERVED', 1.0, ?, 'no', ?, ?, ?, ?, NULL)
        """,
        (
            sig["observation"],
            sig["evidence"],
            sig["severity"],
            sig["recommendation"],
            _PROMPT_VERSION,
            _MODEL_TAG,
            json.dumps(sig),
        ),
    )
    finding_id = cur.lastrowid
    conn.execute(
        "INSERT OR REPLACE INTO flagged_artifacts (key, finding_id) VALUES (?, ?)",
        (sig["key"], finding_id),
    )


def collect_liveness(archive_db: Path | None = None, dry_run: bool = False) -> int:
    """Probe liveness; emit findings for NEW problems, clear resolved ones.

    Edge-triggered dedup: a problem already present in flagged_artifacts is not
    re-reported. A previously-flagged liveness key that is healthy now is deleted
    so a future recurrence re-alerts.

    Returns the number of new findings emitted this run.
    """
    adb = archive_db or ARCHIVE_DB
    signals = gather_signals()
    current_keys = {s["key"] for s in signals}

    if dry_run:
        if not signals:
            print("Liveness: all green — no findings.")
        for s in signals:
            print(f"[{s['severity'].upper()}] {s['observation']}")
            print(f"  key      : {s['key']}")
            print(f"  evidence : {s['evidence']}")
            print(f"  action   : {s['recommendation']}")
        return len(signals)

    conn = sqlite3.connect(str(adb))
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        existing = _existing_liveness_keys(conn)
        new_signals = [s for s in signals if s["key"] not in existing]
        for s in new_signals:
            _emit_finding(conn, s)
        # Clear keys whose problem has resolved (edge-trigger recovery).
        resolved = existing - current_keys
        for key in resolved:
            conn.execute("DELETE FROM flagged_artifacts WHERE key = ?", (key,))
        conn.commit()
    finally:
        conn.close()

    logger.info(
        "collect_liveness: %d new finding(s), %d still-open, %d resolved",
        len(new_signals),
        len(current_keys) - len(new_signals),
        len(existing - current_keys) if not dry_run else 0,
    )
    return len(new_signals)


def main() -> None:
    parser = argparse.ArgumentParser(description="Bastion liveness pillar collector")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Print current unhealthy signals without writing findings.",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    n = collect_liveness(dry_run=args.dry_run)
    if not args.dry_run:
        print(f"Liveness collect complete: {n} new finding(s).")


if __name__ == "__main__":
    main()

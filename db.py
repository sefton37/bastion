#!/usr/bin/env python3
"""
db.py — Bastion database initialization and settings helpers.

Creates and initializes two SQLite databases:
  - bastion.db (operational): events, settings tables
  - bastion-archive.db (archive): incidents, findings tables

Both databases use WAL journal mode.

Usage:
    import db
    db.init_bastion_db(db_path)
    db.init_archive_db(archive_path)

Paths are env-overridable via BASTION_BASE_DIR.
"""

import logging
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# BASE_DIR — env-override for testing; default is ~/dev/bastion.
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
BASTION_DB = BASE_DIR / "bastion.db"
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Settings defaults — seeded on first run via INSERT OR IGNORE (idempotent).
# ---------------------------------------------------------------------------
SETTINGS_DEFAULTS = {
    "health_port": "5007",
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_model": "qwen3:4b",
    "collector_interval_seconds": "60",
    "ai_collector_interval_seconds": "300",
    "trivy_collector_interval_seconds": "86400",
    "remote_collector_enabled": "0",              # disabled by default (DOD-255-9)
    "remote_collector_host": "",                  # e.g. "winhost"
    "remote_collector_url": "",                   # e.g. "http://<remote-host>:5009/spool"
    "remote_collector_token": "",                 # shared secret; set via DB, never in tracked files
    "remote_collector_interval_seconds": "300",   # pull every 5 min
    "remote_collector_targets": "[]",             # JSON array of {host,url,token} dicts; overrides single-host when non-empty (Spec #271)
    "wan_forwarded_ports": "[]",                  # JSON array of declared WAN-forwarded "port/proto" strings, e.g. ["19132/udp"] (Spec #295, A2). Setting key: 'wan_forwarded_ports'.
    "analyzer_enabled": "0",
    "log_level": "INFO",
    # WS2 digest watermark — advances after each successful digest send (Spec #268)
    "last_digested_finding_id": "0",
    "operator_repo_roots": "[]",                  # JSON array of operator-owned repo root paths; used by provenance.resolve_provenance for path containment (Spec #302). Empty by default — does NOT implicitly authorize $HOME.
    "authtap_collector_interval_seconds": "300",  # authtap.py collect_authorization_events cadence (Spec #305, trust engine Phase 2)
    "trust_event_max_age_days": "90",             # bounded trust decay window (Spec #306, trust engine Phase 3) — a trust_event older than this no longer corroborates
    "events_retention_days": "30",                # prune_aged_events retention window (Spec #310) — an already-analyzed events row older than this is deleted
    "events_prune_interval_seconds": "86400",     # daemon._events_prune_job cadence (Spec #310), daily by default
}


def init_bastion_db(db_path: Path) -> None:
    """Create bastion.db, enable WAL, create events and settings tables, seed defaults.

    Idempotent: CREATE TABLE IF NOT EXISTS + INSERT OR IGNORE for settings.
    Safe to call multiple times without duplicating data.

    DOD-4: creates events table
    DOD-5: creates settings table
    DOD-8: PRAGMA journal_mode=WAL
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            source       TEXT NOT NULL,
            event_type   TEXT NOT NULL,
            data         TEXT NOT NULL DEFAULT '{}',
            collected_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    # trust_events — authorization-tap output (Spec #305, trust engine Phase 2).
    # One row per real authorization EVENT (a dpkg install/upgrade the operator
    # actually ran, a sudo command the operator actually invoked), timestamped
    # so a future decay mechanism (Phase 3) can age it. UNIQUE constraint is
    # belt-and-suspenders dedup alongside authtap.py's own byte-offset
    # watermark (INSERT OR IGNORE idiom, mirrors the settings table's own).
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS trust_events (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            kind          TEXT NOT NULL,
            subject       TEXT NOT NULL,
            authorized_at TEXT NOT NULL,
            source_file   TEXT NOT NULL,
            collected_at  TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(kind, subject, authorized_at, source_file)
        )
        """
    )
    for key, value in SETTINGS_DEFAULTS.items():
        conn.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)",
            (key, value),
        )
    conn.commit()
    conn.close()
    logger.info("bastion.db initialized at %s", db_path)


def init_archive_db(archive_db: Path) -> None:
    """Create bastion-archive.db, enable WAL, create incidents, findings, and flagged_artifacts tables.

    Idempotent: CREATE TABLE IF NOT EXISTS throughout.

    DOD-6: creates incidents table
    DOD-7: creates findings table
    DOD-9: PRAGMA journal_mode=WAL
    flagged_artifacts: dedup store for per-artifact analysis (spec #232 redesign)
    """
    archive_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(archive_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            title        TEXT NOT NULL DEFAULT '',
            status       TEXT NOT NULL DEFAULT 'open',
            created_at   TEXT NOT NULL DEFAULT (datetime('now')),
            resolved_at  TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id             INTEGER REFERENCES incidents(id),
            observation             TEXT NOT NULL,
            evidence                TEXT NOT NULL DEFAULT '[]',
            basis                   TEXT NOT NULL DEFAULT 'OBSERVED',
            confidence              REAL NOT NULL DEFAULT 0.0,
            severity                TEXT NOT NULL DEFAULT 'none',
            matches_baseline        TEXT NOT NULL DEFAULT 'unknown',
            recommendation          TEXT NOT NULL DEFAULT '',
            prompt_template_version TEXT NOT NULL,
            model_tag               TEXT NOT NULL,
            raw_json                TEXT,
            finding_error           TEXT,
            created_at              TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS flagged_artifacts (
            key        TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen  TEXT NOT NULL DEFAULT (datetime('now')),
            finding_id INTEGER REFERENCES findings(id)
        )
        """
    )
    conn.commit()
    conn.close()
    logger.info("bastion-archive.db initialized at %s", archive_db)


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Return a sqlite3 connection with PRAGMA busy_timeout=30000 set.

    Shared helper (Spec #309) so every daemon.py call-site -- and any future
    caller (collector.py/authtap.py, migrated in a follow-up spec) -- gets
    the same busy-timeout fix by construction instead of re-deriving the
    PRAGMA line. Large concurrent ingest batches trip SQLite's 5s default
    busy timeout under concurrent writers; 30s gives WAL writers enough
    headroom to serialize instead of raising "database is locked".

    DOD-31: def get_connection
    DOD-32/34: sets PRAGMA busy_timeout=30000
    """
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def get_setting(key: str, default: str | None = None, db_path: Path | None = None) -> str | None:
    """Read one setting from bastion.db. Returns default if absent or on error."""
    path = db_path or BASTION_DB
    try:
        conn = sqlite3.connect(str(path))
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
        conn.close()
        return row[0] if row else default
    except Exception as exc:
        logger.warning("get_setting(%r) failed: %s", key, exc)
        return default


# ---------------------------------------------------------------------------
# Events retention prune (Spec #310, Design constraint E) — mirrors
# authtap.prune_aged_trust_events's shape (bounded, fail-safe, never raises).
# Simpler than that function: events.collected_at always originates from the
# single datetime('now') SQLite idiom (never dual-format like
# trust_events.authorized_at), so no tz-aware/naive branching is needed -- a
# plain SQL WHERE clause suffices.
# ---------------------------------------------------------------------------

def prune_aged_events(db_path, max_age_days: int | None = None) -> int:
    """Delete `events` rows that are BOTH already-analyzed (id <
    last_analyzed_event_id) AND older than `max_age_days` (default: the
    `events_retention_days` setting, falling back to 30).

    A row's "already analyzed" status is defined purely by
    `id < last_analyzed_event_id` -- this function does not need its own
    separate notion of "processed." Never deletes a row that has NOT yet
    been analyzed, regardless of age -- the hard safety constraint this
    function exists to uphold (Spec #310 hard constraint: retention DELETE
    only touches already-analyzed rows, never un-analyzed).

    Runs PRAGMA wal_checkpoint(TRUNCATE) after the delete to actually
    reclaim disk (best-effort -- a checkpoint failure never changes the
    returned count).

    NEVER raises -- any error (missing db/parent dir, missing table, ...) is
    caught; on any failure this returns 0 rather than propagating.

    Args:
        db_path: path to bastion.db.
        max_age_days: override for the retention window; None reads the
            `events_retention_days` setting from bastion.db (default '30').

    Returns:
        The count of events rows actually deleted (0 on any error).
    """
    if max_age_days is None:
        try:
            max_age_days = int(
                get_setting("events_retention_days", default="30", db_path=db_path)
            )
        except Exception as exc:
            logger.warning(
                "prune_aged_events: could not read events_retention_days "
                "setting, defaulting to 30: %s", exc,
            )
            max_age_days = 30

    conn = None
    deleted = 0
    try:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT value FROM settings WHERE key='last_analyzed_event_id'"
        ).fetchone()
        watermark = int(row[0]) if row is not None else 0

        cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        cur = conn.execute(
            "DELETE FROM events WHERE id < ? AND collected_at < ?",
            (watermark, cutoff),
        )
        deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        conn.commit()
    except Exception as exc:
        logger.warning("prune_aged_events: delete failed for %s: %s", db_path, exc)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        return 0

    # Best-effort disk reclaim -- a checkpoint failure never changes the
    # already-committed delete count returned above.
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except Exception as exc:
        logger.warning("prune_aged_events: wal_checkpoint failed for %s: %s", db_path, exc)
    finally:
        try:
            conn.close()
        except Exception:
            pass

    logger.info(
        "prune_aged_events: deleted %d aged+analyzed events row(s) from %s", deleted, db_path
    )
    return deleted

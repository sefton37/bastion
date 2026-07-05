"""
test_db.py — Schema and init tests for Bastion v0 (Spec #222).

DoD coverage:
  test_bastion_db_creates_events_table          -> DOD-4
  test_bastion_db_creates_settings_table        -> DOD-5
  test_bastion_db_is_wal_mode                   -> DOD-8
  test_archive_db_creates_incidents_table       -> DOD-6
  test_archive_db_creates_findings_table        -> DOD-7
  test_archive_db_is_wal_mode                   -> DOD-9
  test_settings_defaults_seeded                 -> DOD-2 (init-only prereq)
  test_init_bastion_db_is_idempotent            -> regression guard
  test_findings_has_prompt_template_version_col -> DOD-32 (schema prereq)
  test_findings_has_model_tag_col               -> DOD-33 (schema prereq)
  test_findings_has_all_seven_output_cols       -> DOD-34 (schema prereq)

All tests MUST FAIL before db.py exists (ModuleNotFoundError).
"""

import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_db():
    """Import db module from bastion repo. Raises ModuleNotFoundError if absent."""
    if "db" in sys.modules:
        del sys.modules["db"]
    sys.path.insert(0, str(BASTION_REPO))
    import db
    return db


# ---------------------------------------------------------------------------
# bastion.db (operational) schema tests
# ---------------------------------------------------------------------------

def test_bastion_db_creates_events_table(tmp_path):
    """init_bastion_db() creates an 'events' table in bastion.db.

    DoD trace: DOD-4
    Fails pre-implementation: ModuleNotFoundError (db.py absent).
    After implementation: table must exist with correct name.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='events'"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "events table not found in bastion.db after init_bastion_db(). "
        "CREATE TABLE events ... is missing from db.py."
    )
    assert row[0] == "events"


def test_bastion_db_creates_settings_table(tmp_path):
    """init_bastion_db() creates a 'settings' table in bastion.db.

    DoD trace: DOD-5
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='settings'"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "settings table not found in bastion.db after init_bastion_db(). "
        "CREATE TABLE settings ... is missing from db.py."
    )
    assert row[0] == "settings"


def test_bastion_db_is_wal_mode(tmp_path):
    """bastion.db is in WAL journal mode after init_bastion_db().

    DoD trace: DOD-8
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    conn = sqlite3.connect(str(db_path))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()

    assert mode == "wal", (
        f"bastion.db journal_mode is '{mode}', expected 'wal'. "
        "Add PRAGMA journal_mode=WAL to init_bastion_db()."
    )


def test_settings_defaults_seeded(tmp_path):
    """SETTINGS_DEFAULTS are seeded into settings table after init_bastion_db().

    DoD trace: DOD-2 (init-only prerequisite)
    Verifies that 'health_port' key exists with value '5007' (Bastion's port).
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT value FROM settings WHERE key='health_port'"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "'health_port' key not found in settings table after init_bastion_db(). "
        "SETTINGS_DEFAULTS must be seeded in init_bastion_db()."
    )
    assert row[0] == "5007", (
        f"health_port is '{row[0]}', expected '5007' (Bastion's loopback port, moved from 5002)."
    )


def test_init_bastion_db_is_idempotent(tmp_path):
    """Running init_bastion_db() twice does not raise or duplicate rows.

    Regression guard — CREATE TABLE IF NOT EXISTS must be used.
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"

    db.init_bastion_db(db_path)
    db.init_bastion_db(db_path)  # second call must not raise

    conn = sqlite3.connect(str(db_path))
    count = conn.execute(
        "SELECT COUNT(*) FROM settings WHERE key='health_port'"
    ).fetchone()[0]
    conn.close()

    assert count == 1, (
        f"health_port appears {count} times in settings after 2 inits. "
        "Use INSERT OR IGNORE or INSERT OR REPLACE to avoid duplicates."
    )


# ---------------------------------------------------------------------------
# bastion-archive.db schema tests
# ---------------------------------------------------------------------------

def test_archive_db_creates_incidents_table(tmp_path):
    """init_archive_db() creates an 'incidents' table in bastion-archive.db.

    DoD trace: DOD-6
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "incidents table not found in bastion-archive.db after init_archive_db(). "
        "CREATE TABLE incidents ... is missing from db.py."
    )
    assert row[0] == "incidents"


def test_archive_db_creates_findings_table(tmp_path):
    """init_archive_db() creates a 'findings' table in bastion-archive.db.

    DoD trace: DOD-7
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='findings'"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "findings table not found in bastion-archive.db after init_archive_db(). "
        "CREATE TABLE findings ... is missing from db.py."
    )
    assert row[0] == "findings"


def test_archive_db_is_wal_mode(tmp_path):
    """bastion-archive.db is in WAL journal mode after init_archive_db().

    DoD trace: DOD-9
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()

    assert mode == "wal", (
        f"bastion-archive.db journal_mode is '{mode}', expected 'wal'. "
        "Add PRAGMA journal_mode=WAL to init_archive_db()."
    )


def test_findings_has_prompt_template_version_col(tmp_path):
    """findings table has 'prompt_template_version' column.

    DoD trace: DOD-32 (schema prerequisite — every finding stores the constitution SHA)
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
    conn.close()

    assert "prompt_template_version" in cols, (
        "findings table is missing 'prompt_template_version' column. "
        "Each finding must record the constitution SHA (DOD-32)."
    )


def test_findings_has_model_tag_col(tmp_path):
    """findings table has 'model_tag' column that is NOT NULL.

    DoD trace: DOD-33
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    pragma_rows = conn.execute("PRAGMA table_info(findings)").fetchall()
    conn.close()

    col_map = {row[1]: row for row in pragma_rows}
    assert "model_tag" in col_map, (
        "findings table is missing 'model_tag' column (DOD-33)."
    )
    # notnull flag is index 3 in PRAGMA table_info
    assert col_map["model_tag"][3] == 1, (
        "model_tag column allows NULL. It must be declared NOT NULL (DOD-33)."
    )


def test_findings_has_all_seven_output_cols(tmp_path):
    """findings table has all 7 required output columns.

    DoD trace: DOD-34 — observation, evidence, basis, confidence, severity,
    matches_baseline, recommendation must all be present and NOT NULL.
    Fails pre-implementation: ModuleNotFoundError.
    """
    db = _import_db()
    archive_path = tmp_path / "bastion-archive.db"
    db.init_archive_db(archive_path)

    conn = sqlite3.connect(str(archive_path))
    pragma_rows = conn.execute("PRAGMA table_info(findings)").fetchall()
    conn.close()

    col_map = {row[1]: row for row in pragma_rows}

    seven_cols = [
        "observation", "evidence", "basis", "confidence",
        "severity", "matches_baseline", "recommendation",
    ]
    for col in seven_cols:
        assert col in col_map, (
            f"findings table is missing '{col}' column. "
            f"All 7 output fields required by DOD-34: {seven_cols}"
        )


# ---------------------------------------------------------------------------
# Spec #306 (trust engine Phase 3) — trust_event_max_age_days setting default
# ---------------------------------------------------------------------------

def test_settings_defaults_includes_trust_event_max_age_days():
    """db.SETTINGS_DEFAULTS includes 'trust_event_max_age_days' == '90'
    (Spec #306 trust engine Phase 3 — bounded trust decay window: a
    trust_event older than this many days no longer corroborates).

    DoD trace: DOD-7, DOD-22.
    """
    db = _import_db()
    assert db.SETTINGS_DEFAULTS.get("trust_event_max_age_days") == "90", (
        f"SETTINGS_DEFAULTS['trust_event_max_age_days'] = "
        f"{db.SETTINGS_DEFAULTS.get('trust_event_max_age_days')!r}, "
        "expected '90'."
    )


# ---------------------------------------------------------------------------
# Spec #309 (HTTP ingest hardening + tap-drain hardening) — get_connection()
# ---------------------------------------------------------------------------

def test_get_connection_sets_busy_timeout(tmp_path):
    """db.get_connection(path) returns a connection with PRAGMA busy_timeout=30000.

    DoD trace: DOD-31/DOD-32/DOD-34 (Spec #309). Large concurrent ingest
    batches currently trip SQLite's 5s default busy timeout under concurrent
    writers; the new shared get_connection() helper must set a 30s timeout
    on every connection it hands out, so daemon.py's own call-sites (and any
    future caller) inherit the fix by construction rather than re-deriving
    the PRAGMA line.

    Fails pre-implementation: AttributeError (db.get_connection does not
    exist yet).
    """
    db = _import_db()
    db_path = tmp_path / "busy-timeout-test.db"

    conn = db.get_connection(db_path)
    row = conn.execute("PRAGMA busy_timeout").fetchone()
    conn.close()

    assert row == (30000,), (
        f"PRAGMA busy_timeout returned {row!r}, expected (30000,). "
        "db.get_connection() must set PRAGMA busy_timeout=30000 on every "
        "connection it returns."
    )


# ---------------------------------------------------------------------------
# Spec #310 (analyzer detection-availability remediation 2/N) —
# db.prune_aged_events -- mirrors test_authtap.py's test_prune_aged_trust_events_*
# shape exactly (Design constraint E).
# ---------------------------------------------------------------------------

def _naive_utc_days_ago(days: float) -> str:
    """A 'datetime(\\'now\\')'-style naive UTC timestamp `days` ago, matching
    the events.collected_at column's own SQLite default idiom exactly (Spec
    #310 Design constraint E: events.collected_at is always this single
    naive format, never dual-format like trust_events.authorized_at)."""
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def _insert_event_row(db_path, collected_at: str) -> int:
    """Insert one events row with an explicit collected_at timestamp
    (overriding the table's own datetime('now') default) and return its
    assigned AUTOINCREMENT id."""
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO events(source, event_type, data, collected_at) VALUES (?, ?, ?, ?)",
        ("port_map_collector", "port_snapshot", "{}", collected_at),
    )
    conn.commit()
    row_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.close()
    return row_id


def _set_last_analyzed_event_id(db_path, event_id: int) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_analyzed_event_id', ?)",
        (str(event_id),),
    )
    conn.commit()
    conn.close()


def test_prune_aged_events_deletes_aged_and_analyzed(tmp_path):
    """A row whose id is BELOW the last_analyzed_event_id watermark (i.e.
    already analyzed) AND whose collected_at is older than the retention
    window is deleted; the returned count matches the count deleted.

    DoD trace: DOD-12. Fails pre-implementation: AttributeError
    (db.prune_aged_events does not exist yet).
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    old_row_id = _insert_event_row(db_path, _naive_utc_days_ago(200))
    _set_last_analyzed_event_id(db_path, old_row_id + 1)  # id < watermark -> analyzed

    deleted = db.prune_aged_events(db_path, max_age_days=30)

    assert deleted == 1, (
        f"prune_aged_events(max_age_days=30) deleted {deleted} rows; "
        "expected exactly 1 (the ~200-day-old, already-analyzed row)."
    )

    conn = sqlite3.connect(str(db_path))
    remaining = conn.execute(
        "SELECT COUNT(*) FROM events WHERE id=?", (old_row_id,)
    ).fetchone()[0]
    conn.close()
    assert remaining == 0, (
        f"Expected the aged+analyzed row (id={old_row_id}) to be deleted; "
        f"it is still present."
    )


def test_prune_aged_events_keeps_unanalyzed_regardless_of_age(tmp_path):
    """A row with id >= the watermark (i.e. NOT YET analyzed) but an
    artificially ANCIENT collected_at MUST survive — the load-bearing safety
    test for the hard constraint "retention DELETE only touches
    already-analyzed rows, never un-analyzed."

    DoD trace: DOD-13 (adversarial/load-bearing). Fails pre-implementation:
    AttributeError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    unanalyzed_row_id = _insert_event_row(db_path, _naive_utc_days_ago(400))
    # last_analyzed_event_id defaults to '0' (never set) -> unanalyzed_row_id
    # (>= 1) is >= the watermark, i.e. NOT yet analyzed.

    deleted = db.prune_aged_events(db_path, max_age_days=30)

    assert deleted == 0, (
        f"prune_aged_events(max_age_days=30) deleted {deleted} rows; "
        "expected 0 -- the seeded row has NOT been analyzed yet (id >= "
        "watermark) and must survive regardless of its age."
    )

    conn = sqlite3.connect(str(db_path))
    remaining = conn.execute(
        "SELECT COUNT(*) FROM events WHERE id=?", (unanalyzed_row_id,)
    ).fetchone()[0]
    conn.close()
    assert remaining == 1, (
        f"Expected the un-analyzed row (id={unanalyzed_row_id}, 400 days old) "
        "to survive prune_aged_events; it was deleted. Retention must NEVER "
        "delete a row the analyzer has not yet finished with."
    )


def test_prune_aged_events_keeps_fresh_analyzed_rows(tmp_path):
    """A row with id < the watermark (already analyzed) but a RECENT
    collected_at survives -- mirrors test_prune_aged_trust_events_keeps_fresh_rows.

    DoD trace: DOD-14. Fails pre-implementation: AttributeError.
    """
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)

    fresh_row_id = _insert_event_row(db_path, _naive_utc_days_ago(1))
    _set_last_analyzed_event_id(db_path, fresh_row_id + 1)  # id < watermark -> analyzed

    deleted = db.prune_aged_events(db_path, max_age_days=30)

    assert deleted == 0, (
        f"prune_aged_events(max_age_days=30) deleted {deleted} rows; "
        "expected 0 -- the seeded row is analyzed but only 1 day old, well "
        "within the 30-day retention window."
    )

    conn = sqlite3.connect(str(db_path))
    remaining = conn.execute(
        "SELECT COUNT(*) FROM events WHERE id=?", (fresh_row_id,)
    ).fetchone()[0]
    conn.close()
    assert remaining == 1, (
        f"Expected the fresh, analyzed row (id={fresh_row_id}, 1 day old) to "
        "survive prune_aged_events; it was deleted."
    )


def test_prune_aged_events_never_raises_on_db_error(tmp_path):
    """prune_aged_events NEVER raises, even against a nonexistent db path
    (missing parent directory, no events/settings tables) -- returns 0.

    DoD trace: DOD-15 (resilience). Fails pre-implementation: AttributeError.
    """
    db = _import_db()
    bad_db_path = tmp_path / "does-not-exist" / "bastion.db"

    try:
        result = db.prune_aged_events(bad_db_path, max_age_days=30)
    except Exception as exc:  # noqa: BLE001 -- this IS the property under test
        pytest.fail(
            f"prune_aged_events raised {exc!r} for a nonexistent db path; "
            "it must NEVER raise."
        )

    assert result == 0, (
        f"prune_aged_events returned {result!r} for a nonexistent db path; "
        "expected 0."
    )

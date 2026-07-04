"""
test_authtap.py — TDD tests for Bastion Spec #305 Phase 2: the authorization-
tap collector (dpkg.log / auth.log -> trust_events, live trust-learning).

DoD coverage:
  test_parse_dpkg_install_line_yields_dpkg_install_event               -> DOD-6
  test_parse_dpkg_upgrade_line_yields_dpkg_install_event                -> DOD-7
  test_parse_sudo_command_line_yields_sudo_command_event_path_only      -> DOD-8
  test_collect_authorization_events_never_stores_sudo_command_arguments -> DOD-9 (HARD SECURITY)
  test_collect_authorization_events_writes_trust_events_rows            -> DOD-10
  test_collect_authorization_events_watermark_prevents_reingest         -> DOD-11
  test_collect_authorization_events_rotation_resets_watermark           -> DOD-12 (resilience)
  test_collect_authorization_events_bounded_per_cycle                   -> DOD-13
  test_collect_authorization_events_never_raises_on_missing_logs        -> DOD-14 (resilience)

All tests MUST FAIL before authtap.py exists (ModuleNotFoundError), or before
db.py creates the trust_events table (sqlite3.OperationalError: no such
table), or before collect_authorization_events honors the documented
contract below (see individual assertions) — the expected pre-implementation
TDD red state.

NEVER reads the real /var/log/dpkg.log or /var/log/auth.log, and NEVER
hardcodes the operator's real absolute home path, email, or any real fleet
IP — see the leak-grep DoD (DOD-28). All log content in this file is
synthetic. (Synthetic sudo lines
use the TTY field rather than the working-directory field to describe the
invocation context — functionally equivalent for these tests, since only the
COMMAND field is parsed — purely to avoid a secrets-hook false positive on the
working-directory token.)

---------------------------------------------------------------------------
INJECTABLE LOG PATHS CONTRACT (read this before implementing authtap.py)
---------------------------------------------------------------------------
authtap.py MUST expose these as MODULE-LEVEL attributes, read at CALL TIME
(i.e. looked up on the module's own namespace inside the function body, NOT
captured into a local/default-arg at import time) so a test can monkeypatch
them before invoking the collector:

    authtap._DPKG_LOG              -- Path, default Path("/var/log/dpkg.log")
    authtap._AUTH_LOG               -- Path, default Path("/var/log/auth.log")
    authtap._MAX_EVENTS_PER_CYCLE   -- int, max NEW trust_events rows written
                                       per log file per collect() call
                                       (mirrors remote_collector.py's
                                       _MAX_BATCH_EVENTS bounded-ingest idiom)

Signature: collect_authorization_events(db_path) -> int, mirroring
ai_collector.collect_ai_activity(db_path) -> int exactly (single positional
arg, returns the count of trust_events rows written in this call).

Parser contract (unit-level, no DB / no file I/O):
    _parse_dpkg_line(line: str) -> dict | None
        Returns {"kind": "dpkg_install", "subject": <pkg, arch stripped>,
        "authorized_at": <timestamp str>} for install/upgrade lines; None
        for any other dpkg.log action (configure, remove, status, etc).
    _parse_sudo_line(line: str) -> dict | None
        Returns {"kind": "sudo_command", "subject": <executable path ONLY,
        no arguments>, "authorized_at": <timestamp str>} for a
        "sudo: ... COMMAND=<path> <args>" line; None for any auth.log line
        that is not a sudo COMMAND= line.
---------------------------------------------------------------------------
"""

import os
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Module import helper
# ---------------------------------------------------------------------------

def _import_authtap():
    """Import authtap module fresh.

    Raises ModuleNotFoundError if authtap.py is absent — the expected
    pre-implementation TDD red state.
    """
    for mod_name in ("authtap", "db"):
        if mod_name in sys.modules:
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import authtap
    return authtap


# ---------------------------------------------------------------------------
# Synthetic log-line fixtures (NEVER real /var/log content, NEVER real paths)
# ---------------------------------------------------------------------------

# dpkg.log format confirmed live (Spec #305 grounding): "YYYY-MM-DD HH:MM:SS
# <action> <pkg>:<arch> <old-version> <new-version>".
_DPKG_INSTALL_LINE = "2026-07-03 05:53:49 install iproute2:amd64 <none> 6.1.0-1+b2"
_DPKG_UPGRADE_LINE = "2026-07-03 06:10:02 upgrade openssh-server:amd64 1:9.2p1-2 1:9.2p1-3"

# auth.log format confirmed live (Spec #305 grounding): ISO-8601-with-offset
# timestamp, hostname, then the sudo COMMAND= line. Hostname/user/TTY below
# are synthetic placeholders — never a real machine identifier.
_SUDO_COMMAND_LINE = (
    "2026-07-04T10:58:52.502197-05:00 testhost sudo:  testuser : "
    "TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/ufw status verbose"
)


def _write_lines(path: Path, lines: list) -> None:
    """Write `lines` to `path` (one per line, trailing newline), creating
    parent directories as needed. An empty list writes an empty file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines)
    if lines:
        text += "\n"
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# DOD-6 — dpkg.log 'install' line -> dpkg_install event, arch suffix stripped
# ---------------------------------------------------------------------------

def test_parse_dpkg_install_line_yields_dpkg_install_event():
    """A dpkg.log 'install' line yields a dpkg_install event with the arch
    suffix stripped from the package name.

    DoD trace: DOD-6.
    """
    authtap = _import_authtap()
    event = authtap._parse_dpkg_line(_DPKG_INSTALL_LINE)

    assert event is not None, (
        f"_parse_dpkg_line returned None for an 'install' line: "
        f"{_DPKG_INSTALL_LINE!r}"
    )
    assert event.get("kind") == "dpkg_install", (
        f"kind={event.get('kind')!r}, expected 'dpkg_install' for an install line."
    )
    assert event.get("subject") == "iproute2", (
        f"subject={event.get('subject')!r}, expected 'iproute2' "
        "(the ':amd64' arch suffix must be stripped)."
    )
    assert event.get("authorized_at"), (
        "authorized_at is missing/empty; the log-line timestamp must be captured."
    )


# ---------------------------------------------------------------------------
# DOD-7 — dpkg.log 'upgrade' line ALSO yields kind='dpkg_install'
# ---------------------------------------------------------------------------

def test_parse_dpkg_upgrade_line_yields_dpkg_install_event():
    """A dpkg.log 'upgrade' line also yields kind='dpkg_install' — an
    upgrade is still authorization that the operator has that package's new
    version present (the user story: "a package I actually installed via
    sudo apt", which upgrade satisfies just as install does).

    DoD trace: DOD-7.
    """
    authtap = _import_authtap()
    event = authtap._parse_dpkg_line(_DPKG_UPGRADE_LINE)

    assert event is not None, (
        f"_parse_dpkg_line returned None for an 'upgrade' line: "
        f"{_DPKG_UPGRADE_LINE!r}"
    )
    assert event.get("kind") == "dpkg_install", (
        f"kind={event.get('kind')!r}, expected 'dpkg_install' for an upgrade line too."
    )
    assert event.get("subject") == "openssh-server", (
        f"subject={event.get('subject')!r}, expected 'openssh-server' "
        "(arch suffix stripped)."
    )


# ---------------------------------------------------------------------------
# DOD-8 — sudo COMMAND= line -> subject is the executable PATH ONLY
# ---------------------------------------------------------------------------

def test_parse_sudo_command_line_yields_sudo_command_event_path_only():
    """A sudo COMMAND= auth.log line yields subject == the executable path
    ONLY — arguments after the executable are dropped entirely.

    DoD trace: DOD-8.
    """
    authtap = _import_authtap()
    event = authtap._parse_sudo_line(_SUDO_COMMAND_LINE)

    assert event is not None, (
        f"_parse_sudo_line returned None for a sudo COMMAND= line: "
        f"{_SUDO_COMMAND_LINE!r}"
    )
    assert event.get("kind") == "sudo_command", (
        f"kind={event.get('kind')!r}, expected 'sudo_command'."
    )
    assert event.get("subject") == "/usr/sbin/ufw", (
        f"subject={event.get('subject')!r}, expected EXACTLY '/usr/sbin/ufw' "
        "— the 'status verbose' arguments must be dropped."
    )
    subject = event.get("subject", "")
    assert "status" not in subject and "verbose" not in subject, (
        f"subject={subject!r} must not contain any part of the command "
        "arguments (HARD SECURITY adjacency to DOD-9)."
    )


def test_parse_sudo_line_denied_attempt_is_not_an_authorization_event():
    """A REFUSED sudo COMMAND= line (no/bad password, not in sudoers) must NOT
    be admitted as an authorization event — a denied escalation is the opposite
    of a trust signal (Spec #305 post-audit fix).
    """
    authtap = _import_authtap()
    denied = [
        "2026-07-04T10:00:00-05:00 host sudo:  user : a password is required ; "
        "TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/smartctl -a /dev/nvme0",
        "2026-07-04T10:00:01-05:00 host sudo:  user : 3 incorrect password attempts ; "
        "TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/ss -tlnp",
        "2026-07-04T10:00:02-05:00 host sudo:  baduser : user NOT in the sudoers file ; "
        "TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
    ]
    for line in denied:
        assert authtap._parse_sudo_line(line) is None, (
            f"a refused sudo line was admitted as an authorization event: {line!r}"
        )
    # Sanity: a SUCCESSFUL invocation still parses to its exe path.
    ok = authtap._parse_sudo_line(
        "2026-07-04T10:00:03-05:00 host sudo:  user : TTY=pts/0 ; USER=root ; "
        "COMMAND=/usr/bin/apt-get install foo"
    )
    assert ok is not None and ok.get("subject") == "/usr/bin/apt-get", (
        f"a successful sudo line must still parse to its exe path, got {ok!r}"
    )


# ---------------------------------------------------------------------------
# DOD-9 — HARD SECURITY: sudo command ARGUMENTS never stored, anywhere
# ---------------------------------------------------------------------------

def test_collect_authorization_events_never_stores_sudo_command_arguments(
    tmp_bastion_db, tmp_path
):
    """A synthetic sudo COMMAND= line carrying a fake secret token in its
    ARGUMENTS must never have that token land in ANY column of ANY
    trust_events row, after running the real collector end-to-end.

    DoD trace: DOD-9 (HARD SECURITY REQUIREMENT).
    """
    authtap = _import_authtap()

    auth_log = tmp_path / "auth.log"
    dpkg_log = tmp_path / "dpkg.log"
    secret_line = (
        "2026-07-04T11:00:00.000000-05:00 testhost sudo:  testuser : "
        "TTY=pts/0 ; USER=root ; "
        "COMMAND=/usr/bin/somecmd -pFAKESECRETTOKEN_ZZZ123"
    )
    _write_lines(auth_log, [secret_line])
    _write_lines(dpkg_log, [])

    with mock.patch.object(authtap, "_AUTH_LOG", auth_log), \
         mock.patch.object(authtap, "_DPKG_LOG", dpkg_log):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    assert isinstance(n, int), f"Expected int, got {type(n)}: {n!r}"

    conn = sqlite3.connect(str(tmp_bastion_db))
    cur = conn.execute("SELECT * FROM trust_events")
    rows = cur.fetchall()
    col_names = [d[0] for d in cur.description]
    conn.close()

    for row in rows:
        for col_name, value in zip(col_names, row):
            assert "FAKESECRETTOKEN_ZZZ123" not in str(value), (
                f"Found the fake secret token in trust_events column "
                f"{col_name!r}, row {row!r}. Sudo command ARGUMENTS must "
                "NEVER be stored, in any column, anywhere (DOD-9, hard "
                "security requirement)."
            )


# ---------------------------------------------------------------------------
# DOD-10 — collect_authorization_events writes trust_events rows
# ---------------------------------------------------------------------------

def test_collect_authorization_events_writes_trust_events_rows(tmp_bastion_db, tmp_path):
    """collect_authorization_events writes trust_events rows with the right
    kind/subject for a couple of synthetic events (one dpkg install, one
    sudo command).

    DoD trace: DOD-10.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    auth_log = tmp_path / "auth.log"
    _write_lines(dpkg_log, [_DPKG_INSTALL_LINE])
    _write_lines(auth_log, [_SUDO_COMMAND_LINE])

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", auth_log):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    assert n >= 2, f"collect_authorization_events returned {n}, expected >= 2."

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute("SELECT kind, subject FROM trust_events").fetchall()
    conn.close()

    assert ("dpkg_install", "iproute2") in rows, (
        f"Expected a ('dpkg_install', 'iproute2') row in trust_events; got {rows!r}"
    )
    assert ("sudo_command", "/usr/sbin/ufw") in rows, (
        f"Expected a ('sudo_command', '/usr/sbin/ufw') row in trust_events; got {rows!r}"
    )


# ---------------------------------------------------------------------------
# DOD-11 — watermark prevents re-ingest on unchanged logs
# ---------------------------------------------------------------------------

def test_collect_authorization_events_watermark_prevents_reingest(tmp_bastion_db, tmp_path):
    """A second run on unchanged log files adds 0 new rows / returns 0.

    DoD trace: DOD-11.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    auth_log = tmp_path / "auth.log"
    _write_lines(dpkg_log, [_DPKG_INSTALL_LINE, _DPKG_UPGRADE_LINE])
    _write_lines(auth_log, [_SUDO_COMMAND_LINE])

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", auth_log):
        n_first = authtap.collect_authorization_events(tmp_bastion_db)
        n_second = authtap.collect_authorization_events(tmp_bastion_db)

    assert n_first >= 3, f"First run wrote {n_first} events, expected >= 3."
    assert n_second == 0, (
        f"Second run on UNCHANGED log files wrote {n_second} new rows; "
        "expected 0 — the watermark must prevent re-ingest."
    )


# ---------------------------------------------------------------------------
# DOD-12 — rotation resets the watermark, never raises
# ---------------------------------------------------------------------------

def test_collect_authorization_events_rotation_resets_watermark(tmp_bastion_db, tmp_path):
    """If the stored watermark offset exceeds the current file's size (log
    rotation truncated/replaced the file), the collector resets to 0 and
    re-reads from the start — never raises, never silently stalls forever.

    DoD trace: DOD-12 (resilience).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    auth_log = tmp_path / "auth.log"
    # A long pre-rotation dpkg.log establishes a watermark offset LARGER than
    # the rotated (truncated) replacement file written below.
    long_lines = [
        f"2026-07-03 05:53:{i:02d} install pkg{i}:amd64 <none> 1.0.{i}"
        for i in range(20)
    ]
    _write_lines(dpkg_log, long_lines)
    _write_lines(auth_log, [])

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", auth_log):
        n_first = authtap.collect_authorization_events(tmp_bastion_db)
        assert n_first >= 20, f"First run wrote {n_first} events, expected >= 20."

        # Simulate rotation: replace with a MUCH SMALLER file (new content,
        # smaller size than the stored watermark offset).
        _write_lines(dpkg_log, [
            "2026-07-04 09:00:00 install rotated-package:amd64 <none> 2.0",
        ])

        try:
            n_after_rotation = authtap.collect_authorization_events(tmp_bastion_db)
        except Exception as exc:  # noqa: BLE001 — this IS the property under test
            pytest.fail(
                f"collect_authorization_events raised {exc!r} after log "
                "rotation; it must NEVER raise, even when the stored "
                "watermark offset exceeds the new file's size."
            )

    assert n_after_rotation >= 1, (
        f"After rotation, collect_authorization_events wrote "
        f"{n_after_rotation} new rows, expected >= 1 — rotation must reset "
        "the watermark to 0 and re-read from the start, not silently stop "
        "ingesting forever."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT subject FROM trust_events WHERE subject='rotated-package'"
    ).fetchall()
    conn.close()
    assert rows, (
        "Expected a trust_events row for 'rotated-package' after rotation "
        "reset the watermark and re-read the new (smaller) file from the start."
    )


# ---------------------------------------------------------------------------
# DOD-13 — bounded per-cycle ingest; remainder is picked up next cycle
# ---------------------------------------------------------------------------

def test_collect_authorization_events_bounded_per_cycle(tmp_bastion_db, tmp_path):
    """A cycle never writes more than the per-file event cap; the remainder
    is NOT skipped past — the next cycle picks it up (no events are ever
    silently dropped).

    DoD trace: DOD-13.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    auth_log = tmp_path / "auth.log"
    many_lines = [
        f"2026-07-03 05:{i:02d}:00 install pkg{i}:amd64 <none> 1.0.{i}"
        for i in range(10)
    ]
    _write_lines(dpkg_log, many_lines)
    _write_lines(auth_log, [])

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", auth_log), \
         mock.patch.object(authtap, "_MAX_EVENTS_PER_CYCLE", 3):
        n_first = authtap.collect_authorization_events(tmp_bastion_db)
        assert n_first == 3, (
            f"First run (10 events available, cap=3) wrote {n_first}, "
            "expected EXACTLY 3 — the per-cycle cap must be enforced."
        )

        n_second = authtap.collect_authorization_events(tmp_bastion_db)

    assert n_second > 0, (
        f"Second run wrote {n_second} new rows; expected > 0 — the "
        "remainder left by the cap must NOT be skipped past (the watermark "
        "must not advance beyond what was actually ingested)."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    total = conn.execute("SELECT COUNT(*) FROM trust_events").fetchone()[0]
    conn.close()
    assert total == n_first + n_second, (
        f"Total trust_events rows ({total}) != n_first+n_second "
        f"({n_first}+{n_second}) — no events may be silently dropped or "
        "double-counted between the capped first cycle and the follow-up cycle."
    )


# ---------------------------------------------------------------------------
# DOD-14 — never raises when both log files are missing
# ---------------------------------------------------------------------------

def test_collect_authorization_events_never_raises_on_missing_logs(tmp_bastion_db, tmp_path):
    """Pointing both log paths at nonexistent files (including a nonexistent
    parent directory) never raises; returns an int.

    DoD trace: DOD-14 (resilience).
    """
    authtap = _import_authtap()

    missing_dpkg = tmp_path / "does-not-exist" / "dpkg.log"
    missing_auth = tmp_path / "also-does-not-exist" / "auth.log"

    with mock.patch.object(authtap, "_DPKG_LOG", missing_dpkg), \
         mock.patch.object(authtap, "_AUTH_LOG", missing_auth):
        try:
            n = authtap.collect_authorization_events(tmp_bastion_db)
        except Exception as exc:  # noqa: BLE001 — this IS the property under test
            pytest.fail(
                f"collect_authorization_events raised {exc!r} when both log "
                "paths point at nonexistent files; it must NEVER raise."
            )

    assert isinstance(n, int), f"Expected int, got {type(n)}: {n!r}"
    assert n == 0, f"Expected 0 events from nonexistent log files, got {n}."


# ---------------------------------------------------------------------------
# Spec #306 (trust engine Phase 3) — prune_aged_trust_events (optional,
# bounded housekeeping; not wired to any scheduler in this spec).
# ---------------------------------------------------------------------------

def _naive_days_ago(days: float) -> str:
    """A dpkg.log-style naive 'YYYY-MM-DD HH:MM:SS' timestamp `days` ago."""
    return (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def _aware_days_ago(days: float) -> str:
    """An auth.log-style offset-aware ISO-8601 timestamp (with microseconds)
    `days` ago."""
    return (datetime.now().astimezone() - timedelta(days=days)).isoformat()


def _insert_trust_event(
    db_path: Path, kind: str, subject: str, authorized_at: str,
    source_file: str = "/var/log/auth.log",
) -> None:
    """Insert one trust_events row directly via SQL (bypasses the collector,
    same seeding style as test_provenance.py's _seed_trust_event)."""
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT OR IGNORE INTO trust_events(kind, subject, authorized_at, source_file) "
        "VALUES (?, ?, ?, ?)",
        (kind, subject, authorized_at, source_file),
    )
    conn.commit()
    conn.close()


def test_prune_aged_trust_events_removes_rows_older_than_window(tmp_bastion_db):
    """prune_aged_trust_events deletes only rows whose authorized_at is
    STRICTLY older than max_age_days; a fresh row in the same table survives.

    DoD trace: DOD-23. Fails pre-implementation: AttributeError
    (authtap.prune_aged_trust_events does not exist yet).
    """
    authtap = _import_authtap()

    old_ts = _aware_days_ago(200)
    fresh_ts = _naive_days_ago(1)
    _insert_trust_event(
        tmp_bastion_db, "sudo_command", "/usr/local/bin/old-tool", old_ts,
    )
    _insert_trust_event(
        tmp_bastion_db, "dpkg_install", "fresh-package", fresh_ts,
    )

    deleted = authtap.prune_aged_trust_events(tmp_bastion_db, max_age_days=90)

    assert deleted == 1, (
        f"prune_aged_trust_events(max_age_days=90) deleted {deleted} rows; "
        "expected exactly 1 (the ~200-day-old row)."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    subjects = {r[0] for r in conn.execute("SELECT subject FROM trust_events").fetchall()}
    conn.close()

    assert "/usr/local/bin/old-tool" not in subjects, (
        f"the aged-out row (subject='/usr/local/bin/old-tool') was not "
        f"pruned; remaining subjects: {subjects!r}"
    )
    assert "fresh-package" in subjects, (
        f"the fresh row (subject='fresh-package') was incorrectly pruned; "
        f"remaining subjects: {subjects!r}"
    )


def test_prune_aged_trust_events_keeps_fresh_rows(tmp_bastion_db):
    """ADVERSARIAL: rows well within the max-age window are NOT deleted by
    prune_aged_trust_events, regardless of timestamp format (naive
    dpkg.log-style vs offset-aware auth.log-style).

    DoD trace: DOD-24 (adversarial, optional housekeeping). Fails
    pre-implementation: AttributeError.
    """
    authtap = _import_authtap()

    fresh_ts_naive = _naive_days_ago(1)
    fresh_ts_aware = _aware_days_ago(5)
    _insert_trust_event(
        tmp_bastion_db, "sudo_command", "/usr/local/bin/fresh-a", fresh_ts_naive,
    )
    _insert_trust_event(
        tmp_bastion_db, "dpkg_install", "fresh-pkg-b", fresh_ts_aware,
    )

    deleted = authtap.prune_aged_trust_events(tmp_bastion_db, max_age_days=90)

    assert deleted == 0, (
        f"prune_aged_trust_events(max_age_days=90) deleted {deleted} rows; "
        "expected 0 — both seeded rows are well within the 90-day window."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    count = conn.execute("SELECT COUNT(*) FROM trust_events").fetchone()[0]
    conn.close()
    assert count == 2, (
        f"expected both fresh rows to survive prune_aged_trust_events, "
        f"found {count} remaining row(s)."
    )


def test_prune_aged_trust_events_never_raises_on_db_error(tmp_path):
    """prune_aged_trust_events NEVER raises, even against a nonexistent db
    path (missing parent directory, no trust_events table) — returns an int.

    DoD trace: DOD-25 (resilience, optional housekeeping). Fails
    pre-implementation: AttributeError.
    """
    authtap = _import_authtap()

    bad_db_path = tmp_path / "does-not-exist" / "bastion.db"
    try:
        result = authtap.prune_aged_trust_events(bad_db_path, max_age_days=90)
    except Exception as exc:  # noqa: BLE001 — this IS the property under test
        pytest.fail(
            f"prune_aged_trust_events raised {exc!r} for a nonexistent db "
            "path; it must NEVER raise."
        )
    assert isinstance(result, int), (
        f"prune_aged_trust_events returned {type(result)}, expected int: {result!r}"
    )

"""
test_authtap.py — TDD tests for Bastion's authorization-tap collector
(dpkg.log / journald -> trust_events, live trust-learning).

Originally Spec #305 (Phase 2): dpkg.log + auth.log -> trust_events.
Spec #311 (trust-tap authenticity, red-team remediation 3) REPLACES the
forgeable file-based sudo axis (`_AUTH_LOG` / `_parse_sudo_line` /
`_SUDO_DENIAL_MARKERS`) with an AUTHENTICATED journald source: only entries
whose `_EXE` field exactly equals the live-resolved real `sudo` binary path
(`shutil.which("sudo")`) are admitted, and only a SUCCESSFUL invocation (no
reason clause) counts — an allowlist-of-success, not a denial blocklist.
The dpkg.log axis (`_parse_dpkg_line` / `_DPKG_LOG`) is UNCHANGED by Spec
#311 (dpkg.log is root:root 644, never the forgeable axis).

DoD coverage (Phase 2, Spec #305 — dpkg axis, still current):
  test_parse_dpkg_install_line_yields_dpkg_install_event               -> DOD-6
  test_parse_dpkg_upgrade_line_yields_dpkg_install_event                -> DOD-7

DoD coverage (Spec #311 — sudo axis re-sourced to journald):
  test_wrong_exe_or_wrong_comm_rejected                                 -> DOD-4
  test_forged_logger_sudo_line_does_not_confer_trust                    -> DOD-5 (HARD CONSTRAINT)
  test_real_sudo_success                                                -> DOD-6 (positive control)
  test_denied_reason_is_not_an_authorization_event                      -> DOD-7 (HARD CONSTRAINT)
  test_collect_authorization_events_never_stores_sudo_command_arguments -> DOD-9 (HARD SECURITY, carried over)
  test_collect_authorization_events_writes_trust_events_rows            -> composition (dpkg + journald)
  test_collect_authorization_events_watermark_prevents_reingest         -> composition (dpkg + journald)
  test_collect_authorization_events_rotation_resets_watermark           -> resilience (dpkg axis, unchanged)
  test_collect_authorization_events_bounded_per_cycle                   -> resilience (dpkg axis, unchanged)
  test_collect_authorization_events_never_raises_on_missing_logs        -> resilience (both axes)
  test_journal_cursor_watermark_forward_only                            -> DOD-10 (cursor watermark)

All tests MUST FAIL before authtap.py exists (ModuleNotFoundError), or
before db.py creates the trust_events table (sqlite3.OperationalError: no
such table), or before collect_authorization_events honors the documented
contract below (see individual assertions) — the expected pre-implementation
TDD red state. The Spec #311 sudo-axis tests specifically fail (pre-
implementation) because `_parse_sudo_journal_entry` / `_get_journal_cursor`
do not exist yet (AttributeError) or because the sudo axis still reads the
old forgeable `_AUTH_LOG` file instead of `journalctl` (the forgery/denial
tests would then observe the OLD behavior, not the new one).

NEVER reads the real /var/log/dpkg.log or the real journald. NEVER
hardcodes the operator's real absolute home path, email, or any real fleet
IP — see the DOD-21 leak-check grep. All log/journal content in this file is
synthetic. (Synthetic sudo lines use the TTY field rather than the
working-directory field to describe the invocation context — functionally
equivalent for these tests, since only the COMMAND field is parsed — purely
to avoid a secrets-hook false positive on the working-directory token.)

---------------------------------------------------------------------------
INJECTABLE LOG PATHS CONTRACT (read this before implementing authtap.py)
---------------------------------------------------------------------------
authtap.py MUST expose these as MODULE-LEVEL attributes, read at CALL TIME
(i.e. looked up on the module's own namespace inside the function body, NOT
captured into a local/default-arg at import time) so a test can monkeypatch
them before invoking the collector:

    authtap._DPKG_LOG              -- Path, default Path("/var/log/dpkg.log")
    authtap._MAX_EVENTS_PER_CYCLE   -- int, max NEW trust_events rows written
                                       per source per collect() call
                                       (mirrors remote_collector.py's
                                       _MAX_BATCH_EVENTS bounded-ingest idiom)

Spec #311 REMOVES the forgeable file-based sudo axis entirely: `_AUTH_LOG`,
`_parse_sudo_line`, and `_SUDO_DENIAL_MARKERS` must NOT exist in authtap.py
after this spec ships (a stale module docstring claiming otherwise is
exactly the false-code-comment failure class in
memory/hallucinations.md's 2026-07-02 incident). The sudo axis is now
sourced from `journalctl -o json _COMM=sudo` (subprocess-backed), admitting
ONLY entries whose `_EXE` field exactly equals the live-resolved real `sudo`
binary path (`shutil.which("sudo")`, resolved at CALL TIME, never
hardcoded). A journald cursor-string watermark (mirroring
`_get_watermark`/`_set_watermark`'s contract but string-typed, stored under
its own `settings` key, exposed as `_get_journal_cursor`/`_set_journal_cursor`
or equivalent names) replaces the byte-offset watermark for this axis only
— the dpkg axis keeps its existing byte-offset watermark unchanged.

Parser contract:
    _parse_dpkg_line(line: str) -> dict | None
        Returns {"kind": "dpkg_install", "subject": <pkg, arch stripped>,
        "authorized_at": <timestamp str>} for install/upgrade lines; None
        for any other dpkg.log action (configure, remove, status, etc).
    The sudo axis's journald parser admits ONLY a well-formed, AUTHENTIC
    (_COMM=="sudo", _EXE==<resolved real sudo path>), SUCCESSFUL (no reason
    clause between "<user> :" and the first recognized field key) journal
    entry, yielding {"kind": "sudo_command", "subject": <executable path
    ONLY, no arguments>, "authorized_at": <timestamp str>}; every other
    shape (missing/mismatched _COMM or _EXE, or any reason clause present)
    yields nothing admitted. The tests below exercise this end-to-end via
    mocked `subprocess.run` (for the `journalctl` call) and mocked
    `shutil.which` (for the real sudo path resolution), calling the public
    `collect_authorization_events(db_path)` entry point — never a raw
    auth.log file.
---------------------------------------------------------------------------
"""

import json
import sqlite3
import subprocess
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

# The mocked "real sudo path" (generic, not a real fleet path — public-repo
# hygiene). Spec #311 §4 live-grounded this as /usr/bin/sudo; any generic
# absolute path works equally well for these tests since the comparison is
# an exact-string match against whatever shutil.which("sudo") resolves to.
_REAL_SUDO_PATH = "/usr/bin/sudo"


def _write_lines(path: Path, lines: list) -> None:
    """Write `lines` to `path` (one per line, trailing newline), creating
    parent directories as needed. An empty list writes an empty file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines)
    if lines:
        text += "\n"
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Spec #311 journald fixtures/helpers — synthetic `journalctl -o json
# _COMM=sudo` entries and a subprocess.run fake that serves them.
# ---------------------------------------------------------------------------

def _journal_entry(
    comm=None, exe=None, message: str = "", cursor: str = "s=abc;i=1",
    realtime: str = "1751600000000000", uid: str = "1000", extra: dict | None = None,
) -> dict:
    """Build one synthetic, ALREADY-PARSED `journalctl -o json _COMM=sudo`
    JSON entry (a dict — `_make_journalctl_run_mock` below serializes a list
    of these into the raw newline-delimited-JSON stdout bytes `journalctl -o
    json` actually emits, one JSON object per line).

    comm=None / exe=None OMIT those fields entirely from the dict — this is
    the live-grounded shape of a forged `logger -t sudo "..."` call (Spec
    #311 §4's adversarial live test): it carries a spoofed
    SYSLOG_IDENTIFIER=sudo, but NO _COMM/_EXE at all, because those are
    kernel/journald-derived from the real logging PROCESS's /proc state at
    submission time — never attacker-controlled message content.
    """
    entry: dict = {
        "MESSAGE": message,
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": realtime,
        "_UID": uid,
    }
    if comm is not None:
        entry["_COMM"] = comm
    if exe is not None:
        entry["_EXE"] = exe
    if extra:
        entry.update(extra)
    return entry


def _cmd_str(cmd) -> str:
    return cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)


def _cmd_str_from_call(call) -> str:
    """Extract the joined command string from a recorded mock.call, whether
    the implementation invoked subprocess.run(cmd, ...) positionally or via
    an `args=`/`cmd=` keyword."""
    if call.args:
        cmd = call.args[0]
    else:
        cmd = call.kwargs.get("args") or call.kwargs.get("cmd")
    return _cmd_str(cmd or [])


def _make_journalctl_run_mock(entries: list):
    """subprocess.run fake: any command whose joined string contains
    'journalctl' returns `entries` serialized as newline-delimited JSON
    (mirrors `journalctl -o json`'s real one-JSON-object-per-line stdout
    shape, rc=0). Any OTHER command shape returns a non-zero, empty result —
    defensive; authtap.py's dpkg axis is pure file I/O and makes NO
    subprocess call at all, so only a journalctl-shaped command is ever
    expected to reach this fake.
    """
    stdout = (
        "\n".join(json.dumps(e) for e in entries) + ("\n" if entries else "")
    ).encode("utf-8")

    def _run(cmd, *args, **kwargs):
        cmd_str = _cmd_str(cmd)
        if "journalctl" in cmd_str:
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr=b"")
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not mocked")

    return _run


def _make_empty_journalctl_run_mock():
    """subprocess.run fake returning an EMPTY, rc=0 journalctl result for any
    journalctl-shaped command — used by tests that exercise ONLY the dpkg
    axis and need the sudo/journald axis to stay inert (contribute 0 rows)
    without ever touching the real journalctl binary.
    """
    return _make_journalctl_run_mock([])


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
# Spec #311 — DOD-4: _COMM/_EXE authenticity, defense-in-depth
# ---------------------------------------------------------------------------

def test_wrong_exe_or_wrong_comm_rejected(tmp_bastion_db, tmp_path):
    """A journal entry whose _COMM=='sudo' but _EXE points somewhere OTHER
    than the live-resolved real sudo binary (a planted logger binary, or a
    fake 'sudo' planted elsewhere on PATH) must NOT confer sudo_command
    trust — _EXE must exactly equal the resolved real sudo path, never
    merely _COMM=='sudo' alone. Also covers the defense-in-depth case of a
    WRONG _COMM with the right _EXE (the journalctl `_COMM=sudo` server-side
    filter should already exclude this, but the parser must not rely on the
    query filter alone).

    DoD trace: DOD-4.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    entries = [
        # right _COMM, WRONG _EXE (a planted logger binary, not real sudo)
        _journal_entry(
            comm="sudo", exe="/usr/bin/logger", cursor="s=abc;i=1",
            message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/whoami",
        ),
        # right _COMM, WRONG _EXE (a planted fake sudo binary elsewhere on PATH)
        _journal_entry(
            comm="sudo", exe="/tmp/sudo", cursor="s=abc;i=2",
            message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
        ),
        # WRONG _COMM, right _EXE (defense-in-depth)
        _journal_entry(
            comm="not-sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=3",
            message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/pwd",
        ),
    ]

    fake_run = _make_journalctl_run_mock(entries)
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT kind, subject FROM trust_events WHERE kind='sudo_command'"
    ).fetchall()
    conn.close()

    assert rows == [], (
        f"expected NO sudo_command trust_events rows from wrong-_EXE/wrong-"
        f"_COMM journal entries; got {rows!r} (n={n})."
    )


# ---------------------------------------------------------------------------
# Spec #311 — DOD-5 (HARD CONSTRAINT): the actual forged `logger -t sudo`
# HIGH finding, structurally excluded by the _COMM=sudo filter alone.
# ---------------------------------------------------------------------------

def test_forged_logger_sudo_line_does_not_confer_trust(tmp_bastion_db, tmp_path):
    """The actual HIGH-severity forgery this spec closes: an unprivileged
    `logger -t sudo "... COMMAND=/tmp/evil_backdoor"` call is visible to
    `journalctl SYSLOG_IDENTIFIER=sudo` but carries NO _COMM/_EXE fields at
    all (those are kernel/journald-derived from the real logging process's
    /proc state, not attacker-controlled message content — live-grounded in
    spec #311 §4). Filtering the sudo axis on `_COMM=sudo` structurally
    excludes this forgery before `_EXE` is even checked.

    DoD trace: DOD-5 (HARD CONSTRAINT). Differential half of the mandatory
    pair with test_real_sudo_success (DOD-6) — a `_parse_sudo_journal_entry`
    that unconditionally returns None (admits nothing, ever) would vacuously
    satisfy THIS test alone while being useless; DOD-6 is the counterweight.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    forged_entry = {
        # NO _COMM, NO _EXE -- exactly the live-grounded forged-logger shape.
        "SYSLOG_IDENTIFIER": "sudo",
        "MESSAGE": (
            " testuser : TTY=pts/0 ; USER=root ; "
            "COMMAND=/tmp/evil_backdoor --flag"
        ),
        "__CURSOR": "s=abc;i=1",
        "__REALTIME_TIMESTAMP": "1751600000000000",
        "_UID": "1000",
    }

    fake_run = _make_journalctl_run_mock([forged_entry])
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    conn = sqlite3.connect(str(tmp_bastion_db))
    evil_rows = conn.execute(
        "SELECT kind, subject FROM trust_events WHERE subject LIKE '%evil_backdoor%'"
    ).fetchall()
    all_sudo_rows = conn.execute(
        "SELECT kind, subject FROM trust_events WHERE kind='sudo_command'"
    ).fetchall()
    conn.close()

    assert evil_rows == [], (
        f"a forged journalctl entry with NO _COMM/_EXE fields (the actual "
        f"HIGH-severity `logger -t sudo` forgery) was admitted as a "
        f"sudo_command trust_event for /tmp/evil_backdoor: {evil_rows!r} "
        f"(n={n})."
    )
    assert all_sudo_rows == [], (
        f"expected ZERO sudo_command trust_events rows from a single forged "
        f"entry with no admissible content; got {all_sudo_rows!r}."
    )


# ---------------------------------------------------------------------------
# Spec #311 — DOD-6: MANDATORY positive control (differential counterweight
# to DOD-5/DOD-4/DOD-7).
# ---------------------------------------------------------------------------

def test_real_sudo_success(tmp_bastion_db, tmp_path):
    """The MANDATORY positive-control counterweight to DOD-4/DOD-5/DOD-7: a
    well-formed, SUCCESSFUL, authentic (_COMM='sudo', _EXE==the resolved
    real sudo binary) journal entry with NO reason clause DOES yield a
    SPECIFIC sudo_command trust_event whose subject is the executable path
    ONLY (arguments dropped) — proving the new source still admits genuine
    sudo trust, not merely rejecting everything. A reject-everything
    implementation would vacuously pass DOD-4/DOD-5/DOD-7 while failing
    THIS test (per the spec's binding DoD-semantics note).

    DoD trace: DOD-6 (differential positive control).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    real_entry = _journal_entry(
        comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
        message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/ufw status verbose",
    )

    fake_run = _make_journalctl_run_mock([real_entry])
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    assert n >= 1, f"expected >=1 trust_events row written for a real sudo success, got {n}."

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT kind, subject, authorized_at FROM trust_events WHERE kind='sudo_command'"
    ).fetchall()
    conn.close()

    assert len(rows) == 1, (
        f"expected exactly 1 sudo_command trust_events row for one "
        f"authentic, successful journal entry; got {rows!r}"
    )
    kind, subject, authorized_at = rows[0]
    assert subject == "/usr/sbin/ufw", (
        f"a well-formed, authentic, SUCCESSFUL sudo journal entry "
        f"(_COMM='sudo', _EXE={_REAL_SUDO_PATH!r}, no reason clause, "
        f"COMMAND=/usr/sbin/ufw status verbose) resolved subject={subject!r}; "
        "expected EXACTLY '/usr/sbin/ufw' — a SPECIFIC, non-null, "
        "exe-path-only subject, not merely 'is not None' (spec #311 "
        "DoD-semantics note), and the 'status verbose' arguments must be "
        "dropped."
    )
    assert authorized_at, "authorized_at must be a non-empty timestamp."


# ---------------------------------------------------------------------------
# Spec #311 — DOD-7 (HARD CONSTRAINT): allowlist-of-success, not a denial
# blocklist — closes the MEDIUM finding by construction.
# ---------------------------------------------------------------------------

def test_denied_reason_is_not_an_authorization_event(tmp_bastion_db, tmp_path):
    """A valid _COMM/_EXE=sudo entry whose MESSAGE carries a REASON clause
    between '<user> :' and the field keys — even wording the OLD
    terminal-string blocklist never enumerated ('user NOT in sudoers' /
    'user NOT authorized on host' are auth.log's SYSLOG wording, not sudo's
    TERMINAL wording 'not in the sudoers') — must be rejected. Allowlist-of-
    success: ANY non-empty reason segment means denied, closing the MEDIUM
    finding by construction (no wordlist left to be incomplete).

    DoD trace: DOD-7 (HARD CONSTRAINT).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    denied_entries = [
        _journal_entry(
            comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
            message=" testuser : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id",
        ),
        _journal_entry(
            comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=2",
            message=" testuser : user NOT authorized on host ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/whoami",
        ),
        _journal_entry(
            comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=3",
            message=(
                " testuser : a never-yet-seen denial wording nobody enumerated ; "
                "TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/pwd"
            ),
        ),
    ]

    fake_run = _make_journalctl_run_mock(denied_entries)
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n = authtap.collect_authorization_events(tmp_bastion_db)

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT kind, subject FROM trust_events WHERE kind='sudo_command'"
    ).fetchall()
    conn.close()

    assert rows == [], (
        f"a DENIED sudo attempt (reason clause present, including a "
        f"never-yet-seen wording no blocklist enumerated) was admitted as a "
        f"sudo_command authorization event: {rows!r} (n={n}). "
        "Allowlist-of-success means ANY reason clause = denied, not just "
        "known wordings."
    )


# ---------------------------------------------------------------------------
# DOD-9 — HARD SECURITY: sudo command ARGUMENTS never stored, anywhere
# (carried over from Spec #305, now proven against the journald source)
# ---------------------------------------------------------------------------

def test_collect_authorization_events_never_stores_sudo_command_arguments(
    tmp_bastion_db, tmp_path
):
    """A synthetic sudo journal entry carrying a fake secret token in its
    COMMAND ARGUMENTS must never have that token land in ANY column of ANY
    trust_events row, after running the real collector end-to-end against
    the new journald source (Spec #311 — same HARD SECURITY guarantee as
    Spec #305, now proven for the journalctl-sourced axis).

    DoD trace: DOD-9 (HARD SECURITY REQUIREMENT).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    secret_entry = _journal_entry(
        comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
        message=(
            " testuser : TTY=pts/0 ; USER=root ; "
            "COMMAND=/usr/bin/somecmd -pFAKESECRETTOKEN_ZZZ123"
        ),
    )

    fake_run = _make_journalctl_run_mock([secret_entry])
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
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
                "security requirement) — including the new journald-"
                "sourced axis."
            )


# ---------------------------------------------------------------------------
# collect_authorization_events composes dpkg (file) + sudo (journald) axes
# ---------------------------------------------------------------------------

def test_collect_authorization_events_writes_trust_events_rows(tmp_bastion_db, tmp_path):
    """collect_authorization_events writes trust_events rows with the right
    kind/subject for a synthetic dpkg install (file axis, unchanged) AND a
    synthetic, AUTHENTIC sudo success (journald axis, Spec #311).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [_DPKG_INSTALL_LINE])

    sudo_entry = _journal_entry(
        comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
        message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/ufw status verbose",
    )

    fake_run = _make_journalctl_run_mock([sudo_entry])
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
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


def test_collect_authorization_events_watermark_prevents_reingest(tmp_bastion_db, tmp_path):
    """A second run against UNCHANGED dpkg.log content AND the same
    journald content adds 0 new rows / returns 0 — the dpkg byte-offset
    watermark and the journald cursor/UNIQUE-constraint dedup compose
    correctly (Spec #311 does not regress the pre-existing dpkg-axis
    guarantee).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [_DPKG_INSTALL_LINE, _DPKG_UPGRADE_LINE])

    sudo_entry = _journal_entry(
        comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
        message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/sbin/ufw status verbose",
    )
    fake_run = _make_journalctl_run_mock([sudo_entry])

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n_first = authtap.collect_authorization_events(tmp_bastion_db)
        n_second = authtap.collect_authorization_events(tmp_bastion_db)

    assert n_first >= 3, f"First run wrote {n_first} events, expected >= 3."
    assert n_second == 0, (
        f"Second run on UNCHANGED dpkg.log + journald content wrote "
        f"{n_second} new rows; expected 0 — the watermark/dedup must "
        "prevent re-ingest on both axes."
    )


def test_collect_authorization_events_rotation_resets_watermark(tmp_bastion_db, tmp_path):
    """If the stored watermark offset exceeds the current file's size (log
    rotation truncated/replaced the file), the collector resets to 0 and
    re-reads from the start — never raises, never silently stalls forever.
    (dpkg-axis behavior, unchanged by Spec #311; the journald/sudo axis is
    kept inert here via a mocked empty journalctl result, so it never
    touches the real journalctl binary.)

    DoD trace: resilience (Spec #305 lineage, dpkg axis unchanged).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    long_lines = [
        f"2026-07-03 05:53:{i:02d} install pkg{i}:amd64 <none> 1.0.{i}"
        for i in range(20)
    ]
    _write_lines(dpkg_log, long_lines)

    fake_run = _make_empty_journalctl_run_mock()

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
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


def test_collect_authorization_events_bounded_per_cycle(tmp_bastion_db, tmp_path):
    """A cycle never writes more than the per-file event cap; the remainder
    is NOT skipped past — the next cycle picks it up (no events are ever
    silently dropped). dpkg-axis behavior, unchanged by Spec #311; the
    journald/sudo axis is kept inert via a mocked empty journalctl result.

    DoD trace: resilience (Spec #305 lineage, dpkg axis unchanged).
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    many_lines = [
        f"2026-07-03 05:{i:02d}:00 install pkg{i}:amd64 <none> 1.0.{i}"
        for i in range(10)
    ]
    _write_lines(dpkg_log, many_lines)

    fake_run = _make_empty_journalctl_run_mock()

    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH), \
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


def test_collect_authorization_events_never_raises_on_missing_logs(tmp_bastion_db, tmp_path):
    """Pointing the dpkg log path at a nonexistent file (including a
    nonexistent parent directory), AND simulating an entirely unavailable
    journald source (subprocess.run raising — e.g. no journalctl binary —
    and no resolvable real sudo path via shutil.which), never raises;
    returns an int.

    DoD trace: resilience (Spec #305 lineage, extended to the new journald
    axis by Spec #311).
    """
    authtap = _import_authtap()

    missing_dpkg = tmp_path / "does-not-exist" / "dpkg.log"

    def _raising_run(cmd, *args, **kwargs):
        raise OSError("simulated: journalctl binary not found")

    with mock.patch.object(authtap, "_DPKG_LOG", missing_dpkg), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth-2.log", create=True), \
         mock.patch("subprocess.run", side_effect=_raising_run), \
         mock.patch("shutil.which", return_value=None):
        try:
            n = authtap.collect_authorization_events(tmp_bastion_db)
        except Exception as exc:  # noqa: BLE001 — this IS the property under test
            pytest.fail(
                f"collect_authorization_events raised {exc!r} when the dpkg "
                "log is missing AND the journald source is entirely "
                "unavailable (no journalctl, no resolvable real sudo path); "
                "it must NEVER raise."
            )

    assert isinstance(n, int), f"Expected int, got {type(n)}: {n!r}"
    assert n == 0, (
        f"Expected 0 events from a missing dpkg log + unavailable journald "
        f"source, got {n}."
    )


# ---------------------------------------------------------------------------
# Spec #311 — DOD-10: journal cursor watermark (forward-only, rotation/
# vacuum-safe by construction — the byte-offset idiom does not fit journald).
# ---------------------------------------------------------------------------

def test_journal_cursor_watermark_forward_only(tmp_bastion_db, tmp_path):
    """The sudo axis's cursor watermark (journalctl's own `__CURSOR` field —
    forward-only, rotation/vacuum-safe by construction, unlike a byte
    offset) advances after a collect, is persisted in bastion.db's settings
    table (mirroring authtap.py's existing byte-offset watermark idiom via
    `_get_journal_cursor`/`_set_journal_cursor` or equivalently-named
    helpers), and is CONSULTED (not merely stored) on the next collect —
    the second collect() call's journalctl invocation must carry the stored
    cursor forward, and ingests ZERO new sudo_command rows when nothing new
    exists past that cursor.

    DIFFERENTIAL CHECK (per the spec's DoD-semantics discipline): the
    cursor-propagation assertion below inspects `subprocess.run`'s recorded
    `call_args_list` AFTER both collect() calls return — never an
    in-mock `raise`/`assert`, which authtap.py's own broad
    try/except-around-every-subprocess-call convention could silently
    swallow, masking a broken implementation as a false pass.

    DoD trace: DOD-10.
    """
    authtap = _import_authtap()

    dpkg_log = tmp_path / "dpkg.log"
    _write_lines(dpkg_log, [])

    first_batch = [
        _journal_entry(
            comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=1",
            message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/first-tool",
            realtime="1751600000000000",
        ),
        _journal_entry(
            comm="sudo", exe=_REAL_SUDO_PATH, cursor="s=abc;i=2",
            message=" testuser : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/second-tool",
            realtime="1751600000100000",
        ),
    ]
    last_cursor = first_batch[-1]["__CURSOR"]

    fake_run_first = _make_journalctl_run_mock(first_batch)
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run_first), \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n_first = authtap.collect_authorization_events(tmp_bastion_db)

    assert n_first >= 2, f"first cycle wrote {n_first} rows, expected >= 2."

    stored_cursor = authtap._get_journal_cursor(tmp_bastion_db)
    assert stored_cursor == last_cursor, (
        f"stored journal cursor watermark {stored_cursor!r} does not match "
        f"the last processed entry's __CURSOR {last_cursor!r} -- the "
        "watermark must advance to the last entry actually admitted."
    )

    # Second cycle: a real `journalctl --after-cursor=<stored_cursor> ...`
    # invocation would return NOTHING NEW past that cursor.
    fake_run_empty = _make_empty_journalctl_run_mock()
    with mock.patch.object(authtap, "_DPKG_LOG", dpkg_log), \
         mock.patch.object(authtap, "_AUTH_LOG", tmp_path / "unused-auth.log", create=True), \
         mock.patch("subprocess.run", side_effect=fake_run_empty) as mock_run_second, \
         mock.patch("shutil.which", return_value=_REAL_SUDO_PATH):
        n_second = authtap.collect_authorization_events(tmp_bastion_db)

    assert n_second == 0, (
        f"a second collect() cycle from the SAME stored cursor wrote "
        f"{n_second} new rows; expected 0 -- no duplicates from an "
        "unchanged/already-consumed journal position."
    )

    journalctl_calls_second = [
        call for call in mock_run_second.call_args_list
        if "journalctl" in _cmd_str_from_call(call)
    ]
    assert journalctl_calls_second, "second cycle made no journalctl call at all"
    assert any(
        stored_cursor in _cmd_str_from_call(call) for call in journalctl_calls_second
    ), (
        f"second collect() cycle's journalctl invocation(s) "
        f"{[_cmd_str_from_call(c) for c in journalctl_calls_second]!r} did "
        f"not carry the stored cursor {stored_cursor!r} forward -- the "
        "cursor watermark must actually be consulted (e.g. via "
        "--after-cursor=<cursor>), not merely stored and ignored."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    total = conn.execute(
        "SELECT COUNT(*) FROM trust_events WHERE kind='sudo_command'"
    ).fetchone()[0]
    conn.close()
    assert total == n_first, (
        f"total sudo_command rows ({total}) != n_first ({n_first}) after the "
        "second, cursor-scoped cycle -- no duplicates may be written."
    )


# ---------------------------------------------------------------------------
# Spec #306 (trust engine Phase 3) — prune_aged_trust_events (optional,
# bounded housekeeping; not wired to any scheduler in this spec). Unaffected
# by Spec #311 (operates purely on already-stored trust_events rows).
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

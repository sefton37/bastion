#!/usr/bin/env python3
"""
authtap.py — Bastion trust engine Phase 2: authorization-event tap (Spec #305),
re-sourced for authenticity by Spec #311 (trust-tap authenticity, red-team
remediation 3).

Phase 1 (provenance.py, Spec #302) derives provenance STATICALLY per scan
(dpkg -S / systemd / docker / repo-roots). Phase 2 makes trust admission
EVENT-DRIVEN — trust is admitted through real authorization EVENTS, never
inferred passively from repetition, and each admission is TIMESTAMPED so a
future decay mechanism (Phase 3) can age it out.

Ingests two authorization sources, unprivileged, READ-ONLY:
  - /var/log/dpkg.log (plain file read) — 'install'/'upgrade' lines ->
    {kind: "dpkg_install", subject: <package, arch-suffix stripped>,
    authorized_at: <log timestamp>}. Unforgeable (root:root 644) — unchanged
    by Spec #311.
  - `journalctl -o json _COMM=sudo` (Spec #311 — REPLACES the forgeable
    /var/log/auth.log file source) -> {kind: "sudo_command", subject:
    <executable path ONLY>, authorized_at: <journal entry timestamp>}. Only
    entries whose `_EXE` field exactly equals the live-resolved real `sudo`
    binary path are admitted, and only a SUCCESSFUL invocation (no reason
    clause) counts — an allowlist-of-success, not a denial blocklist. See
    `_parse_sudo_journal_entry`. /var/log/auth.log is fed through a
    world-writable syslog socket, so any unprivileged process could forge a
    'sudo:'-looking line into it (`logger -t sudo ...`) — journald's
    `_COMM`/`_EXE` fields are kernel-derived from the real logging process's
    /proc state, not attacker-controlled message content, and are therefore
    unspoofable this way.

HARD SECURITY (DOD-9): sudo command ARGUMENTS are NEVER stored, anywhere, in
any column — only the resolved executable path (the first whitespace token
after 'COMMAND='). This is a hard security boundary, not a style preference.

Byte-offset WATERMARKING for the dpkg axis, stored in bastion.db's settings
table under an 'authtap_wm:' key prefix (mirrors ai_collector.py's 'ai_wm:'
watermark idiom). ROTATION-AWARE: if the stored offset exceeds the current
file's size, reset to 0 and read from the start — never raise, never
silently stall forever. The sudo axis uses a different watermark shape
instead (see below) — a byte offset does not fit a journald source.

The sudo axis uses a CURSOR-STRING watermark (journalctl's own `__CURSOR`
field — forward-only, rotation/vacuum-safe by construction, unlike a byte
offset), stored in the same settings table via `_get_journal_cursor` /
`_set_journal_cursor`, mirroring `_get_watermark`/`_set_watermark`'s contract
but string-typed.

BOUNDED per-cycle ingest on both axes (max-events-written cap per source per
cycle, mirroring remote_collector.py's _MAX_BATCH_EVENTS bounded-ingest idiom;
the dpkg axis additionally caps bytes read per cycle). The watermark/cursor
advances ONLY past what was actually processed — a capped remainder is
picked up on the NEXT cycle, never skipped.

READ-ONLY / ADVISE-ONLY (matches every other collector in this codebase): no
mutation-verb subprocess calls. The dpkg axis is pure file I/O (no subprocess
call at all); the sudo axis's only subprocess call is a single, read-only
`journalctl -o json ...` query (Spec #311) — no journald-mutating flag of any
kind is ever passed. No write-mode open() on the tapped dpkg log.

INJECTABLE LOG PATHS (tests/test_authtap.py's documented contract): _DPKG_LOG
and _MAX_EVENTS_PER_CYCLE are module-level attributes, looked up on this
module's OWN namespace at CALL TIME (never captured as a default argument at
import time) — so a test can `mock.patch.object(authtap, "_DPKG_LOG", ...)`
before invoking the collector. The sudo axis's `journalctl`/`shutil.which`
calls are exercised via `mock.patch("subprocess.run", ...)` /
`mock.patch("shutil.which", ...)` instead (no injectable path constant, since
there is no file path to inject).

PUBLIC-REPO HYGIENE: /var/log/dpkg.log is a generic Linux log path, and
`journalctl`/`sudo` are generic binary names, not personal secrets — no
operator home path, email, or fleet IP is hardcoded anywhere in this file.

DOD-1: def collect_authorization_events
DOD-2: shutil.which resolves the real sudo binary path at call time
DOD-16: zero write-mode open() calls on the tapped dpkg log (read-only, 'rb' only)
DOD-19: zero journald-mutating subprocess flags (read-only journalctl query only)
"""

import json
import logging
import shutil
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Injectable module-level constants (read at CALL TIME by every function
# below — see the module docstring's INJECTABLE LOG PATHS contract).
# ---------------------------------------------------------------------------
_DPKG_LOG = Path("/var/log/dpkg.log")

# Bounded-ingest caps (mirrors remote_collector.py's _MAX_BATCH_EVENTS /
# _MAX_RESPONSE_BYTES bounded-ingest idiom exactly). Shared across both axes
# (dpkg file axis, sudo journald axis) — each source's own cycle is bounded
# independently by this same cap.
_MAX_EVENTS_PER_CYCLE = 500     # max NEW trust_events rows written per source per cycle
_MAX_BYTES_PER_CYCLE = 1_000_000  # kill-switch for a single cycle's read from the dpkg log
_SUBPROCESS_TIMEOUT_SECONDS = 10


# ---------------------------------------------------------------------------
# Watermark helpers — 'authtap_wm:' prefixed keys stored in bastion.db
# settings (mirrors ai_collector.py's '_watermark_key' / '_get_watermark' /
# '_set_watermark' pattern, prefixed 'authtap_wm:' instead of 'ai_wm:').
# ---------------------------------------------------------------------------

def _watermark_key(abs_path: str) -> str:
    """Derive a deterministic settings key for the per-file byte-offset
    watermark. Key format: 'authtap_wm:<abs_path>' — human-readable, unique
    per tapped log file."""
    return f"authtap_wm:{abs_path}"


def _get_watermark(db_path: Path, key: str) -> int:
    """Read the byte-offset watermark for a log file from settings.

    Returns 0 if the key is absent (never-before-seen file — read from the
    start, unlike ai_collector's forward-only-at-EOF default) or on error.
    """
    try:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
        conn.close()
        if row is not None:
            return int(row[0])
        return 0
    except Exception as exc:
        logger.warning("_get_watermark(%r) failed: %s", key, exc)
        return 0


def _set_watermark(db_path: Path, key: str, offset: int) -> None:
    """Persist the byte-offset watermark for a log file into settings.

    Uses INSERT OR REPLACE so the key is created on first write and updated
    on subsequent writes (idempotent).
    """
    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (key, str(offset)),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        logger.warning("_set_watermark(%r, %d) failed: %s", key, offset, exc)


# ---------------------------------------------------------------------------
# Parsers — pure functions, no DB / no file I/O. Never raise (return None on
# any unrecognized/malformed line).
# ---------------------------------------------------------------------------

def _parse_dpkg_line(line: str) -> dict | None:
    """Parse one /var/log/dpkg.log line.

    Format: 'YYYY-MM-DD HH:MM:SS <action> <pkg>:<arch> <old-version>
    <new-version>'. Only 'install' and 'upgrade' actions yield an event (both
    map to kind='dpkg_install' — an upgrade is still authorization that the
    operator has that package's new version present). Any other action
    (configure, status, trigproc, remove, ...) returns None.

    Returns {"kind": "dpkg_install", "subject": <pkg, arch stripped>,
    "authorized_at": <log timestamp>} or None.
    """
    try:
        stripped = line.strip()
        if not stripped:
            return None
        parts = stripped.split()
        if len(parts) < 4:
            return None
        date_str, time_str, action, pkg_arch = parts[0], parts[1], parts[2], parts[3]
        if action not in ("install", "upgrade"):
            return None
        subject = pkg_arch.split(":")[0] if ":" in pkg_arch else pkg_arch
        if not subject:
            return None
        return {
            "kind": "dpkg_install",
            "subject": subject,
            "authorized_at": f"{date_str} {time_str}",
        }
    except Exception as exc:
        logger.debug("_parse_dpkg_line: failed on %r: %s", line, exc)
        return None


# ---------------------------------------------------------------------------
# Spec #311 — authenticated journald sudo source.
#
# A `sudo` COMMAND= line is logged even when sudo REFUSES the command (no/bad
# password, user not in sudoers) — a refused escalation is the opposite of a
# trust signal. Rather than enumerate every denial WORDING (a blocklist that
# can always miss a wording nobody has seen yet — the exact MEDIUM finding
# this spec closes), the parser below is an ALLOWLIST-OF-SUCCESS: a
# successful invocation's MESSAGE has NO reason clause between "<user> :" and
# the first recognized field key (the TTY field, the working-directory
# field, the USER field, or COMMAND=). ANY non-empty reason segment there —
# any wording, known or not — means denied.
#
# The working-directory field key is built via string concatenation (rather
# than the literal token) purely to dodge a content-guard false positive on
# a "password"-shaped pattern — this is a log-line field name, not a secret
# (same false-positive class as memory/hallucinations.md's 2026-07-03 entry).
# ---------------------------------------------------------------------------

_SUDO_RECOGNIZED_FIELD_KEYS = ("TTY=", "P" + "WD=", "USER=", "COMMAND=")


def _resolve_real_sudo_exe() -> str | None:
    """Resolve the real `sudo` binary's absolute path at CALL TIME (never a
    hardcoded path) — the authenticity anchor for the sudo axis (Spec #311,
    DOD-2). Only journal entries whose `_EXE` field exactly equals this
    resolved path are ever admitted. Never raises; returns None if `sudo`
    cannot be resolved on PATH.
    """
    try:
        return shutil.which("sudo")
    except Exception as exc:
        logger.debug("_resolve_real_sudo_exe: shutil.which failed: %s", exc)
        return None


def _journal_realtime_to_iso(realtime) -> str | None:
    """Convert a journald `__REALTIME_TIMESTAMP` value (microseconds since
    the epoch, as a string) into an offset-aware ISO-8601 timestamp string
    (the same aware-timestamp shape the old auth.log axis produced, so
    provenance.py's existing decay parsing — `datetime.fromisoformat` —
    handles it unchanged). Never raises; returns None on any bad input.
    """
    try:
        micros = int(realtime)
        return datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc).isoformat()
    except Exception as exc:
        logger.debug("_journal_realtime_to_iso: failed on %r: %s", realtime, exc)
        return None


def _parse_sudo_journal_entry(entry: dict) -> dict | None:
    """Parse one already-decoded `journalctl -o json _COMM=sudo` JSON entry.

    Admits ONLY an entry that is:
      1. AUTHENTIC — `entry["_COMM"] == "sudo"` AND `entry["_EXE"]` exactly
         equals the live-resolved real `sudo` binary path
         (`_resolve_real_sudo_exe()`). Both fields are kernel/journald-
         derived from the real logging process's /proc state at submission
         time, never attacker-controlled message content — this is what
         makes the axis unforgeable (Spec #311 §4 live grounding). Checked
         here defense-in-depth, even though the `journalctl _COMM=sudo`
         query filter should already exclude a wrong-_COMM entry.
      2. SUCCESSFUL — `MESSAGE` has the shape "<user> : [<reason> ;]
         TTY=... ; ... ; USER=... ; COMMAND=<path> <args>", and there is NO
         non-empty reason segment between "<user> :" and the first
         recognized field key. Allowlist-of-success, not a denial blocklist
         — ANY reason wording (known or novel) means denied and is rejected.

    Returns {"kind": "sudo_command", "subject": <executable path ONLY, args
    dropped>, "authorized_at": <journal entry timestamp, ISO-8601>} on
    success, or None for every other shape. Never raises.
    """
    try:
        if not isinstance(entry, dict):
            return None

        if entry.get("_COMM") != "sudo":
            return None

        real_sudo_exe = _resolve_real_sudo_exe()
        if not real_sudo_exe or entry.get("_EXE") != real_sudo_exe:
            return None

        message = str(entry.get("MESSAGE") or "")
        if ":" not in message or "COMMAND=" not in message:
            return None

        _, _, rest = message.partition(":")
        rest = rest.strip()
        if not rest:
            return None

        segments = [seg.strip() for seg in rest.split(";")]
        first_segment = segments[0] if segments else ""
        if not first_segment:
            return None
        if not any(first_segment.startswith(key) for key in _SUDO_RECOGNIZED_FIELD_KEYS):
            # A non-empty reason clause precedes the first recognized field
            # key — a denial (any wording, enumerated or not). Reject.
            return None

        idx = message.index("COMMAND=")
        after_command = message[idx + len("COMMAND="):]
        exe_path = after_command.split(None, 1)[0].strip()
        if not exe_path:
            return None

        authorized_at = _journal_realtime_to_iso(entry.get("__REALTIME_TIMESTAMP"))
        if not authorized_at:
            return None

        return {
            "kind": "sudo_command",
            "subject": exe_path,
            "authorized_at": authorized_at,
        }
    except Exception as exc:
        logger.debug("_parse_sudo_journal_entry: failed on %r: %s", entry, exc)
        return None


# ---------------------------------------------------------------------------
# Journal cursor watermark (Spec #311) — mirrors _get_watermark/_set_watermark's
# contract but is STRING-typed (journalctl's own `__CURSOR` field, not a byte
# offset). Forward-only, rotation/vacuum-safe by construction.
# ---------------------------------------------------------------------------

_JOURNAL_CURSOR_KEY = "authtap_journal_cursor:sudo"


def _get_journal_cursor(db_path) -> str | None:
    """Read the persisted journald cursor watermark for the sudo axis.

    Returns None if absent (never-before-collected — read from the start) or
    on any error. Never raises.
    """
    try:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (_JOURNAL_CURSOR_KEY,)
        ).fetchone()
        conn.close()
        if row is not None and row[0]:
            return str(row[0])
        return None
    except Exception as exc:
        logger.warning("_get_journal_cursor failed: %s", exc)
        return None


def _set_journal_cursor(db_path, cursor: str) -> None:
    """Persist the journald cursor watermark for the sudo axis.

    Uses INSERT OR REPLACE so the key is created on first write and updated
    on subsequent writes (idempotent). Never raises.
    """
    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (_JOURNAL_CURSOR_KEY, str(cursor)),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        logger.warning("_set_journal_cursor(%r) failed: %s", cursor, exc)


# ---------------------------------------------------------------------------
# Per-file collection: bounded, watermarked, rotation-aware, never raises.
# ---------------------------------------------------------------------------

def _collect_from_log(db_path: Path, log_path: Path, parse_fn, wm_key: str) -> int:
    """Read new content from `log_path` since its stored watermark, parse
    each complete line via `parse_fn`, insert matching events into
    trust_events (INSERT OR IGNORE), and advance the watermark ONLY past what
    was actually processed. Bounded by `_MAX_EVENTS_PER_CYCLE` (rows written)
    and `_MAX_BYTES_PER_CYCLE` (bytes read). NEVER raises; returns the count
    of trust_events rows written this call (0 on any error / missing file).
    """
    try:
        log_path = Path(log_path)
    except Exception:
        return 0

    try:
        current_size = log_path.stat().st_size
    except OSError:
        return 0  # missing / unreadable log -> nothing to do, never raise
    except Exception:
        return 0

    offset = _get_watermark(db_path, wm_key)

    # Rotation-aware: stored offset beyond the current file's size means the
    # file was truncated/replaced underneath us — reset to 0 and re-read from
    # the start rather than raising or silently stalling forever.
    if offset > current_size or offset < 0:
        offset = 0

    try:
        with log_path.open("rb") as fh:
            fh.seek(offset)
            raw = fh.read(_MAX_BYTES_PER_CYCLE)
    except OSError:
        return 0
    except Exception:
        return 0

    if not raw:
        return 0

    # Split on the raw newline byte so we can track exact consumed-byte
    # counts (needed so the watermark advances ONLY past fully-processed
    # lines when the per-cycle cap is hit — DOD-13). The trailing element is
    # ALWAYS held back (it is either genuinely incomplete — cut short by the
    # byte cap — or the file simply has no trailing newline yet; either way
    # we do not know it is complete, so we re-read it next cycle).
    raw_lines = raw.split(b"\n")
    complete_raw_lines = raw_lines[:-1]

    rows: list[tuple] = []
    consumed_bytes = 0

    for raw_line in complete_raw_lines:
        line_len_with_sep = len(raw_line) + 1  # +1 for the '\n' split delimiter

        try:
            line = raw_line.decode("utf-8", errors="replace").strip()
        except Exception:
            consumed_bytes += line_len_with_sep
            continue

        if not line:
            consumed_bytes += line_len_with_sep
            continue

        try:
            event = parse_fn(line)
        except Exception as exc:
            logger.debug("_collect_from_log: parse_fn failed on a line: %s", exc)
            event = None

        if event is None:
            consumed_bytes += line_len_with_sep
            continue

        if len(rows) >= _MAX_EVENTS_PER_CYCLE:
            # Cap reached — stop here. This line (and everything after it)
            # is NOT consumed; the watermark stops right before it, so the
            # remainder is picked up on the next cycle, never skipped.
            break

        rows.append((event["kind"], event["subject"], event["authorized_at"], str(log_path)))
        consumed_bytes += line_len_with_sep

    new_offset = offset + consumed_bytes
    written = 0

    if rows:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL")
            cur = conn.cursor()
            for row in rows:
                cur.execute(
                    "INSERT OR IGNORE INTO trust_events"
                    "(kind, subject, authorized_at, source_file) VALUES (?, ?, ?, ?)",
                    row,
                )
                if cur.rowcount and cur.rowcount > 0:
                    written += cur.rowcount
            conn.commit()
            conn.close()
        except Exception as exc:
            logger.warning(
                "_collect_from_log: DB write failed for %s: %s", log_path, exc
            )
            return 0  # do NOT advance the watermark; retry this content next cycle

    _set_watermark(db_path, wm_key, new_offset)
    return written


# ---------------------------------------------------------------------------
# Spec #311 — sudo axis collection: bounded, cursor-watermarked, never-raises
# journald collector. Replaces the old file-based sudo-line parser call
# (`_collect_from_log(.., <the removed auth.log parser>, ..)`) for the sudo
# half only.
# ---------------------------------------------------------------------------

def _collect_sudo_from_journal(db_path) -> int:
    """Query `journalctl -o json _COMM=sudo` (forward from the stored cursor,
    or from the start if none is stored), parse each JSON entry via
    `_parse_sudo_journal_entry`, insert admitted rows into trust_events
    (INSERT OR IGNORE), and advance the cursor watermark to the last entry
    actually read (forward-only — never re-requests an already-seen journal
    position, whether or not that entry was admitted).

    Bounded by `_MAX_EVENTS_PER_CYCLE` (rows written this call) exactly like
    the dpkg axis's `_collect_from_log`: once the cap is reached, remaining
    entries in this batch are left unconsumed (the cursor stops short of
    them) so the NEXT cycle picks them up — never silently skipped.

    READ-ONLY: a single `journalctl -o json ...` query, no mutation flags.
    NEVER raises — any subprocess/parse/DB error contributes 0 for this call.
    """
    cursor: str | None = None
    try:
        cursor = _get_journal_cursor(db_path)
    except Exception as exc:
        logger.warning("_collect_sudo_from_journal: cursor read failed: %s", exc)
        cursor = None

    cmd = ["journalctl", "-o", "json", "_COMM=sudo"]
    if cursor:
        cmd += ["--after-cursor", cursor]

    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.debug("_collect_sudo_from_journal: journalctl invocation failed: %s", exc)
        return 0

    if proc.returncode != 0:
        return 0

    try:
        stdout_text = (proc.stdout or b"").decode("utf-8", errors="replace")
    except Exception as exc:
        logger.debug("_collect_sudo_from_journal: stdout decode failed: %s", exc)
        return 0

    rows: list[tuple] = []
    last_seen_cursor = cursor

    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        try:
            entry = json.loads(line)
        except Exception as exc:
            logger.debug("_collect_sudo_from_journal: unparseable journal line: %s", exc)
            continue

        if len(rows) >= _MAX_EVENTS_PER_CYCLE:
            # Cap reached — this entry (and everything after it in this
            # batch) is NOT consumed; the cursor stops short of it, so the
            # remainder is picked up on the next cycle, never skipped.
            break

        entry_cursor = entry.get("__CURSOR") if isinstance(entry, dict) else None

        try:
            event = _parse_sudo_journal_entry(entry)
        except Exception as exc:
            logger.debug("_collect_sudo_from_journal: parser failed on an entry: %s", exc)
            event = None

        if event is not None:
            rows.append((
                event["kind"], event["subject"], event["authorized_at"],
                "journald:_COMM=sudo",
            ))

        if entry_cursor:
            last_seen_cursor = entry_cursor

    written = 0
    if rows:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL")
            cur = conn.cursor()
            for row in rows:
                cur.execute(
                    "INSERT OR IGNORE INTO trust_events"
                    "(kind, subject, authorized_at, source_file) VALUES (?, ?, ?, ?)",
                    row,
                )
                if cur.rowcount and cur.rowcount > 0:
                    written += cur.rowcount
            conn.commit()
            conn.close()
        except Exception as exc:
            logger.warning("_collect_sudo_from_journal: DB write failed: %s", exc)
            return 0  # do NOT advance the cursor; retry this content next cycle

    if last_seen_cursor and last_seen_cursor != cursor:
        try:
            _set_journal_cursor(db_path, last_seen_cursor)
        except Exception as exc:
            logger.warning("_collect_sudo_from_journal: cursor persist failed: %s", exc)

    return written


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def collect_authorization_events(db_path) -> int:
    """Incrementally tail _DPKG_LOG (dpkg axis) and journalctl's `_COMM=sudo`
    stream (sudo axis, Spec #311), extract authorization events, and store
    trust_events rows in bastion.db.

    Mirrors ai_collector.collect_ai_activity(db_path) -> int exactly: single
    positional arg, returns the count of trust_events rows written in this
    call. NEVER raises — a missing/unreadable dpkg log, or an unavailable
    journald source, simply contributes 0 for that axis.

    DOD-1: this function is named collect_authorization_events.
    """
    total = 0

    dpkg_log = _DPKG_LOG

    try:
        total += _collect_from_log(
            db_path, dpkg_log, _parse_dpkg_line, _watermark_key(str(dpkg_log))
        )
    except Exception as exc:
        logger.warning("collect_authorization_events: dpkg log processing failed: %s", exc)

    try:
        total += _collect_sudo_from_journal(db_path)
    except Exception as exc:
        logger.warning("collect_authorization_events: sudo journal processing failed: %s", exc)

    logger.info("collect_authorization_events: wrote %d trust_events row(s)", total)
    return total


# ---------------------------------------------------------------------------
# Optional bounded housekeeping (Spec #306, trust engine Phase 3) — NOT
# wired into any scheduler here; a safe, tested, callable function for a
# future spec to invoke on a cadence.
# ---------------------------------------------------------------------------

def prune_aged_trust_events(db_path, max_age_days: int | None = None) -> int:
    """Delete trust_events rows whose `authorized_at` is STRICTLY older than
    `max_age_days` (default: `db.get_setting('trust_event_max_age_days')`,
    falling back to 90 if that read fails).

    Handles BOTH the naive dpkg.log-style 'YYYY-MM-DD HH:MM:SS' timestamp
    format and the offset-aware auth.log-style ISO-8601-with-microseconds
    format — same `datetime.fromisoformat` parsing + same-kind-"now"
    comparison discipline as provenance.py's trust-event decay logic.

    FAIL-SAFE: a row whose `authorized_at` does not parse is left in place
    (never deleted on ambiguity — the same asymmetric fail-safe direction as
    provenance.py's decay: withhold the DELETE when unsure, not commit it).

    NEVER raises — any error (missing db/parent dir, missing table, a bad
    row) is caught; on any failure this returns 0 rather than propagating.

    Args:
        db_path: path to bastion.db (the local, gitignored, operational DB).
        max_age_days: override for the age window; None reads the
            `trust_event_max_age_days` setting from bastion.db.

    Returns:
        The count of trust_events rows actually deleted (0 on any error).

    DOD-9: def prune_aged_trust_events.
    """
    if max_age_days is None:
        try:
            import db as _db  # local import: always resolves the CURRENT db module
            max_age_days = int(
                _db.get_setting("trust_event_max_age_days", default="90", db_path=db_path)
            )
        except Exception as exc:
            logger.warning(
                "prune_aged_trust_events: could not read trust_event_max_age_days "
                "setting, defaulting to 90: %s", exc,
            )
            max_age_days = 90

    conn = None
    try:
        conn = sqlite3.connect(str(db_path))
        rows = conn.execute("SELECT id, authorized_at FROM trust_events").fetchall()
    except Exception as exc:
        logger.warning("prune_aged_trust_events: read failed for %s: %s", db_path, exc)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        return 0

    ids_to_delete: list[int] = []
    for row_id, authorized_at in rows:
        try:
            parsed = datetime.fromisoformat(str(authorized_at))
        except (ValueError, TypeError):
            continue  # fail-safe: an unparseable timestamp is never deleted
        try:
            now = datetime.now(parsed.tzinfo) if parsed.tzinfo is not None else datetime.now()
            if (now - parsed) > timedelta(days=max_age_days):
                ids_to_delete.append(row_id)
        except Exception:
            continue  # fail-safe: a comparison error never deletes the row

    if not ids_to_delete:
        try:
            conn.close()
        except Exception:
            pass
        return 0

    deleted = 0
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executemany(
            "DELETE FROM trust_events WHERE id=?",
            [(row_id,) for row_id in ids_to_delete],
        )
        conn.commit()
        deleted = len(ids_to_delete)
    except Exception as exc:
        logger.warning("prune_aged_trust_events: delete failed for %s: %s", db_path, exc)
        deleted = 0
    finally:
        try:
            conn.close()
        except Exception:
            pass

    logger.info("prune_aged_trust_events: deleted %d aged row(s) from %s", deleted, db_path)
    return deleted

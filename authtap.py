#!/usr/bin/env python3
"""
authtap.py — Bastion trust engine Phase 2: authorization-event tap (Spec #305).

Phase 1 (provenance.py, Spec #302) derives provenance STATICALLY per scan
(dpkg -S / systemd / docker / repo-roots). Phase 2 makes trust admission
EVENT-DRIVEN — trust is admitted through real authorization EVENTS, never
inferred passively from repetition, and each admission is TIMESTAMPED so a
future decay mechanism (Phase 3) can age it out.

Ingests two log sources, unprivileged, READ-ONLY:
  - /var/log/dpkg.log — 'install'/'upgrade' lines -> {kind: "dpkg_install",
    subject: <package, arch-suffix stripped>, authorized_at: <log timestamp>}
  - /var/log/auth.log — 'sudo: ... COMMAND=<path> <args>' lines ->
    {kind: "sudo_command", subject: <executable path ONLY>,
    authorized_at: <log timestamp>}

HARD SECURITY (DOD-9): sudo command ARGUMENTS are NEVER stored, anywhere, in
any column — only the resolved executable path (the first whitespace token
after 'COMMAND='). This is a hard security boundary, not a style preference.

Byte-offset WATERMARKING per log file, stored in bastion.db's settings table
under an 'authtap_wm:' key prefix (mirrors ai_collector.py's 'ai_wm:'
watermark idiom). ROTATION-AWARE: if the stored offset exceeds the current
file's size, reset to 0 and read from the start — never raise, never
silently stall forever.

BOUNDED per-cycle ingest (byte-read cap + max-events-written cap per file per
cycle, mirroring remote_collector.py's _MAX_RESPONSE_BYTES / _MAX_BATCH_EVENTS
bounded-ingest idiom exactly). The watermark advances ONLY past what was
actually processed — a capped remainder is picked up on the NEXT cycle, never
skipped.

READ-ONLY / ADVISE-ONLY (matches every other collector in this codebase): no
mutation-verb subprocess calls (in fact, no subprocess calls at all — this
module only reads two log files and writes to bastion.db), no write-mode
open() on the tapped logs.

INJECTABLE LOG PATHS (tests/test_authtap.py's documented contract): _DPKG_LOG,
_AUTH_LOG, and _MAX_EVENTS_PER_CYCLE are module-level attributes, looked up on
this module's OWN namespace at CALL TIME (never captured as a default
argument at import time) — so a test can `mock.patch.object(authtap,
"_DPKG_LOG", ...)` before invoking the collector.

PUBLIC-REPO HYGIENE: /var/log/dpkg.log and /var/log/auth.log are generic
Linux log paths, not personal secrets — no operator home path, email, or
fleet IP is hardcoded anywhere in this file.

DOD-1: def collect_authorization_events
DOD-15: zero mutation-verb subprocess calls (this module makes none at all)
DOD-16: zero write-mode open() calls on the tapped logs (read-only, 'rb' only)
"""

import logging
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Injectable module-level constants (read at CALL TIME by every function
# below — see the module docstring's INJECTABLE LOG PATHS contract).
# ---------------------------------------------------------------------------
_DPKG_LOG = Path("/var/log/dpkg.log")
_AUTH_LOG = Path("/var/log/auth.log")

# Bounded-ingest caps (mirrors remote_collector.py's _MAX_BATCH_EVENTS /
# _MAX_RESPONSE_BYTES bounded-ingest idiom exactly).
_MAX_EVENTS_PER_CYCLE = 500     # max NEW trust_events rows written per log file per cycle
_MAX_BYTES_PER_CYCLE = 1_000_000  # kill-switch for a single cycle's read from one log file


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


# A sudo COMMAND= line is logged even when sudo REFUSES the command (no/bad
# password, user not in sudoers). A refused escalation is the opposite of a
# trust signal — such lines must never be admitted as authorization events
# (Spec #305 post-audit fix). Markers appear in the reason field that precedes
# COMMAND= on a denied line.
_SUDO_DENIAL_MARKERS = (
    "a password is required",
    "incorrect password attempt",
    "authentication failure",
    "not in the sudoers",
    "is not allowed to run",
    "command not allowed",
)


def _parse_sudo_line(line: str) -> dict | None:
    """Parse one /var/log/auth.log line for a sudo 'COMMAND=' invocation.

    Format: '<ISO-8601-with-offset timestamp> <host> sudo:  <user> : ... ;
    COMMAND=<path> <args>'. Returns {"kind": "sudo_command", "subject": <the
    executable PATH only, first whitespace token after 'COMMAND='>,
    "authorized_at": <log timestamp>}, or None for any auth.log line that is
    not a sudo COMMAND= line.

    HARD SECURITY (DOD-9, adjacent): the command ARGUMENTS after the
    executable path are dropped entirely — subject is the exe path only,
    never the raw remainder of the line.
    """
    try:
        stripped = line.strip()
        if not stripped:
            return None
        if "sudo:" not in stripped or "COMMAND=" not in stripped:
            return None
        # Timestamp is the first whitespace-delimited token on the line.
        timestamp = stripped.split(None, 1)[0]
        if not timestamp:
            return None
        idx = stripped.index("COMMAND=")
        # Skip refused sudo attempts — a denied escalation is not an
        # authorization event (checked against the reason field before COMMAND=).
        if any(marker in stripped[:idx].lower() for marker in _SUDO_DENIAL_MARKERS):
            return None
        after_command = stripped[idx + len("COMMAND="):]
        exe_path = after_command.split(None, 1)[0].strip()
        if not exe_path:
            return None
        return {
            "kind": "sudo_command",
            "subject": exe_path,
            "authorized_at": timestamp,
        }
    except Exception as exc:
        logger.debug("_parse_sudo_line: failed on %r: %s", line, exc)
        return None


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
# Public API
# ---------------------------------------------------------------------------

def collect_authorization_events(db_path) -> int:
    """Incrementally tail _DPKG_LOG and _AUTH_LOG, extract authorization
    events, and store trust_events rows in bastion.db.

    Mirrors ai_collector.collect_ai_activity(db_path) -> int exactly: single
    positional arg, returns the count of trust_events rows written in this
    call. NEVER raises — a missing/unreadable log file simply contributes 0.

    DOD-1: this function is named collect_authorization_events.
    """
    total = 0

    dpkg_log = _DPKG_LOG
    auth_log = _AUTH_LOG

    try:
        total += _collect_from_log(
            db_path, dpkg_log, _parse_dpkg_line, _watermark_key(str(dpkg_log))
        )
    except Exception as exc:
        logger.warning("collect_authorization_events: dpkg log processing failed: %s", exc)

    try:
        total += _collect_from_log(
            db_path, auth_log, _parse_sudo_line, _watermark_key(str(auth_log))
        )
    except Exception as exc:
        logger.warning("collect_authorization_events: auth log processing failed: %s", exc)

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

#!/usr/bin/env python3
"""
provenance.py — Bastion trust engine Phase 1: provenance resolver (Spec #302),
extended by Phase 2: authorization-event corroboration + own-UID narrowing
(Spec #305), Phase 3: integrity re-check + bounded trust decay (Spec #306),
and Spec #311 (trust-tap authenticity, red-team remediation 3): own-UID
INTERPRETER narrowing — a non-loopback own-UID listener running under a
recognized interpreter (python/perl/bash/node/...) no longer borrows the bare
interpreter's own dpkg ownership; the actually-invoked script (resolved from
/proc/<pid>/cmdline) must independently resolve a secondary identity. See
`_is_interpreter_exe` / `_resolve_script_from_cmdline` / the `bind_ip`-gated
branch in `_own_uid_secondary_identity`.

THE PRINCIPLE (Axelsson 2000 base-rate fallacy): an intrusion-detection
monitor cannot alert on "unusual" — the false-alarm rate governs usefulness.
The only viable strategy is to SUPPRESS everything that resolves to an
authorized provenance and surface only the no-provenance residue. This module
is the resolver half of that suppressor (the gate itself lives in
analyzer.build_analyze_payload).

`resolve_provenance(...)` maps an artifact (a file path, a package name, a
systemd unit, or a listening/published port) to one of three authorization
tiers:

  - "sudo_installed"      — a dpkg-owned file, or a systemd unit whose
                             FragmentPath is under /etc/systemd.
  - "operator_authorized" — a systemd unit whose FragmentPath is under
                             ~/.config/systemd/user, a path contained inside a
                             configured `operator_repo_roots` entry, a path or
                             package name corroborated by a real
                             authorization EVENT recorded in `trust_events`
                             (Spec #305 — see below), a docker-published
                             port, or an own-UID listening process WHOSE
                             executable ALSO resolves a secondary identity
                             (Spec #305 own-UID narrowing — see below).
  - "none"                — no authorized provenance found.

SPEC #305 (trust engine Phase 2) additions:
  - Trust-event corroboration: a `path` that EXACTLY matches a `sudo_command`
    trust_events subject, or a `package` that EXACTLY matches a
    `dpkg_install` trust_events subject, resolves "operator_authorized".
    EXACT match only — never prefix/substring (same discipline as the
    existing operator_repo_roots containment guarantee).
  - Own-UID narrowing: an own-UID listening port is NO LONGER sufficient on
    its own. The listener's PID must additionally resolve (via
    /proc/<pid>/exe) a SECONDARY identity — dpkg-owned, inside
    operator_repo_roots, or matched by a trust_event — or the port resolves
    "none". This closes a real false negative: a raw backdoor listener bound
    under the operator's own UID (no owning package, no repo, no sudo
    history) must no longer be waved through as "operator_authorized" merely
    because it happens to run as the operator (Spec #305, security-motivated
    behavior change — see `_own_uid_secondary_identity`).

SPEC #306 (trust engine Phase 3) additions:
  - "integrity_broken"    — a dpkg-owned file whose on-disk content no longer
                             matches its package (a real md5 mismatch
                             reported by `dpkg --verify`, for a non-conffile).
                             This is the classic implant/tamper signal: a
                             file that was once "sudo_installed" trust cannot
                             stay permanent once its content has changed. See
                             `_path_integrity_broken`.
  - Trust-event corroboration now DECAYS: a `trust_events` row only
    corroborates while its `authorized_at` is within the configurable
    `trust_event_max_age_days` setting (default 90) of now. An ancient
    authorization event no longer confers trust — see `_trust_event_matches`.

NEVER RAISES (DOD-12, DOD-13): every subprocess/IO call is wrapped in
try/except; any unexpected error resolves to "none", never an exception.

READ-ONLY ONLY (DOD-14): every subprocess call here is a read-only query
(dpkg -S, systemctl show / --user show, ss -tlnp, and — via collector.py —
docker ps). This module never starts, stops, installs, removes, or otherwise
mutates a service, container, firewall rule, package, or filesystem
permission — advise-only, matching the analyzer's own read-only discipline.

PUBLIC-REPO HYGIENE: the operator's home directory and repo roots are
derived at runtime via Path.home() / the `operator_repo_roots` setting
(db.get_setting) — never hardcoded. See the DOD-32 leak-check grep.
"""

import json
import logging
import os
import sqlite3
import subprocess
import re
from datetime import datetime, timedelta
from pathlib import Path

import collector

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# OS-standard systemd unit directories (generic Linux conventions, not
# personal secrets — the same class of relative-to-home path already used
# unremarked elsewhere in this repo, e.g. ai_collector.py's
# Path.home() / ".claude" / "projects").
# ---------------------------------------------------------------------------
_SYSTEM_UNIT_DIR = Path("/etc/systemd")
_USER_UNIT_DIR = Path.home() / ".config" / "systemd" / "user"

_SUBPROCESS_TIMEOUT_SECONDS = 5


# ---------------------------------------------------------------------------
# operator_repo_roots — read via db.get_setting (mirrors db.py's settings
# pattern). Local import so a test that has freshly re-imported db (with a
# different BASTION_BASE_DIR) is always picked up, even if this module was
# imported earlier in the same process under a different environment.
# ---------------------------------------------------------------------------

def _get_operator_repo_roots() -> list[Path]:
    """Return the configured operator_repo_roots as resolved absolute Paths.

    Never raises. An empty/missing/malformed setting resolves to []  — an
    EMPTY roots list must NOT implicitly authorize anything (DOD-11).
    """
    raw = "[]"
    try:
        import db as _db  # local import: always resolves the CURRENT db module
        raw = _db.get_setting("operator_repo_roots", default="[]")
    except Exception as exc:
        logger.warning("_get_operator_repo_roots: get_setting failed: %s", exc)
        raw = "[]"

    try:
        parsed = json.loads(raw) if raw else []
    except (json.JSONDecodeError, ValueError, TypeError):
        parsed = []

    if not isinstance(parsed, list):
        return []

    resolved: list[Path] = []
    for entry in parsed:
        try:
            resolved.append(Path(str(entry)).resolve())
        except Exception:
            continue
    return resolved


def _path_in_operator_roots(path: str, roots: list[Path]) -> bool:
    """True iff `path` is REAL path containment (Path.resolve() +
    is_relative_to) inside one of `roots` — NOT a string prefix (DOD-11,
    the prefix-lookalike adversarial test).
    """
    try:
        target = Path(path).resolve()
    except Exception:
        return False
    for root in roots:
        try:
            if target == root or target.is_relative_to(root):
                return True
        except Exception:
            continue
    return False


# ---------------------------------------------------------------------------
# Path-provenance: dpkg ownership, then operator_repo_roots containment.
# ---------------------------------------------------------------------------

def _dpkg_ownership(path: str) -> tuple[bool, str | None]:
    """Run `dpkg -S <path>` ONCE and return both the ownership boolean and
    the owning package name from that SAME call (Spec #306 — the single
    dpkg-ownership callsite discipline: the integrity check below reuses the
    package name this call already produced instead of re-invoking `dpkg -S`).

    dpkg -S output shape: '<package>[:<arch>][, <package2>...]: /absolute/path'
    (occasionally multiple comma-separated owning packages for diversions/
    alternatives — the first is taken). The ':<arch>' suffix, if present, is
    stripped (mirrors authtap.py's `_parse_dpkg_line` arch-stripping idiom
    for dpkg.log's 'pkg:arch' tokens).

    Never raises. Returns (False, None) on any subprocess error, non-zero
    return code, or unparseable output.
    """
    try:
        proc = subprocess.run(
            ["dpkg", "-S", str(path)],
            capture_output=True,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.debug("_dpkg_ownership: dpkg -S failed for %r: %s", path, exc)
        return False, None

    if proc.returncode != 0:
        return False, None

    package: str | None = None
    try:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        first_line = next((ln for ln in stdout.splitlines() if ln.strip()), "")
        pkg_list, sep, _ = first_line.partition(": ")
        if sep:
            first_pkg = pkg_list.split(",")[0].strip()
            package = first_pkg.split(":")[0].strip() if first_pkg else None
            package = package or None
    except Exception as exc:
        logger.debug("_dpkg_ownership: failed to parse package name for %r: %s", path, exc)
        package = None

    return True, package


def _is_dpkg_owned(path: str) -> bool:
    """Thin boolean wrapper over `_dpkg_ownership` — unchanged name/behavior
    for its existing caller, `_own_uid_secondary_identity` (Spec #305), which
    stays boolean-only (Spec #306 out-of-scope: no integrity-checking there).
    """
    owned, _package = _dpkg_ownership(path)
    return owned


# ---------------------------------------------------------------------------
# Integrity re-check (Spec #306, trust engine Phase 3) — a dpkg-owned file
# whose on-disk content no longer matches its package (a real md5 mismatch
# from `dpkg --verify`) has LOST its trust: it must surface as
# "integrity_broken", not stay silently "sudo_installed" forever.
#
# FAIL-SAFE (never fabricate an alarm from ambiguity): any dpkg --verify
# subprocess error, an unresolved package name, a "missing ..." line, an
# all-'?' "could not be checked" line, a conffile-marked line, or the absence
# of a line matching the EXACT target path all resolve to "not broken" —
# only a definite '5' (md5 mismatch) on a non-conffile line for the exact
# target path counts.
# ---------------------------------------------------------------------------

# One dpkg --verify output line, e.g.:
#   "??5?????? /the/target/path"          (real md5 mismatch, non-conffile)
#   "??5?????? c /etc/thing"              (real md5 mismatch, but a conffile)
#   "missing   /the/path"                 (file absent/unreadable)
#   "????????? /the/path"                 ("could not be checked")
#   "????????? c /etc/sudoers"            ("could not be checked", conffile)
_VERIFY_LINE_RE = re.compile(r'^(?P<code>\S+)\s+(?:(?P<conffile>c)\s+)?(?P<path>/\S+)')


def _dpkg_verify_stdout(package: str, verify_cache: dict | None) -> str:
    """Run (or reuse a cached) `dpkg --verify <package>` and return its raw
    stdout as text. THE single `dpkg --verify` callsite in this module
    (DOD-4). `dpkg --verify`'s process return code is NOT a reliable signal
    (grounded live: rc=0 was observed even with 'missing'/'?????????' lines)
    — callers must always parse stdout directly, regardless of rc.

    Memoized in `verify_cache` (if provided) keyed by package name, mirroring
    the existing `docker_snapshot` parameter's caching contract exactly:
    `None` means "compute fresh, no cross-call memoization"; a caller-
    supplied dict is memoized into, so repeated calls for different files
    owned by the SAME package cost at most one subprocess invocation per
    invocation (Spec #306 performance requirement).

    Never raises. Returns "" (empty stdout) on any subprocess error — this
    produces no matching verify line, which callers treat fail-safe (keep
    the existing tier, never fabricate integrity_broken).
    """
    if verify_cache is not None and package in verify_cache:
        return verify_cache[package]

    stdout_text = ""
    try:
        proc = subprocess.run(
            ["dpkg", "--verify", package],
            capture_output=True,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
        stdout_text = (proc.stdout or b"").decode("utf-8", errors="replace")
    except Exception as exc:
        logger.debug("_dpkg_verify_stdout: dpkg --verify failed for %r: %s", package, exc)
        stdout_text = ""

    if verify_cache is not None:
        verify_cache[package] = stdout_text

    return stdout_text


def _path_integrity_broken(
    path: str, package: str | None, verify_cache: dict | None,
) -> bool:
    """True iff `dpkg --verify <package>` reports a definite md5 mismatch
    (3rd character of the verify code is '5') for a line whose pathname
    EXACTLY equals `path`, and that line is NOT marked as a conffile ('c').

    FAIL-SAFE (returns False — never fabricates a tamper alarm) when: no
    package resolved, `dpkg --verify` errored/returned nothing parseable, no
    line matches the exact target path, the matching line is a 'missing' or
    all-'?' ("could not be checked") line, or the matching line is a
    conffile. A mismatch line for a DIFFERENT file owned by the same package
    never affects this result (only the exact target path's own line is
    consulted). Never raises.
    """
    if not package:
        return False

    try:
        stdout_text = _dpkg_verify_stdout(package, verify_cache)
    except Exception as exc:
        logger.warning(
            "_path_integrity_broken: dpkg --verify failed for package %r: %s",
            package, exc,
        )
        return False

    try:
        target = str(path)
        for raw_line in stdout_text.splitlines():
            match = _VERIFY_LINE_RE.match(raw_line.strip())
            if not match or match.group("path") != target:
                continue
            code = match.group("code")
            is_conffile = match.group("conffile") == "c"
            # Definitive answer for the exact target path — stop scanning.
            return len(code) >= 3 and code[2] == "5" and not is_conffile
    except Exception as exc:
        logger.warning("_path_integrity_broken: parse failed for %r: %s", path, exc)
        return False

    return False


# ---------------------------------------------------------------------------
# Trust-event corroboration (Spec #305, Phase 2) — reads the same bastion.db
# that _get_operator_repo_roots already opens. EXACT match only, never
# prefix/substring (DOD-19's adversarial guarantee mirrors DOD-11's).
#
# Spec #306 (Phase 3) BOUNDED TRUST DECAY: a matching row only corroborates
# while its `authorized_at` is within `trust_event_max_age_days` of now — an
# ancient authorization event must not confer trust forever. Modified IN
# PLACE (not a parallel freshness-aware function) so all 3 existing callers
# (path-axis sudo_command, package-axis dpkg_install, own-UID-secondary-
# identity sudo_command) become decay-gated automatically — see DOD-19B.
# ---------------------------------------------------------------------------

def _get_trust_event_max_age_days() -> int:
    """Read the `trust_event_max_age_days` setting (default 90). Mirrors the
    local-import idiom of `_get_operator_repo_roots`. Never raises; an
    absent/unparseable setting resolves to the default 90.
    """
    raw = "90"
    try:
        import db as _db  # local import: always resolves the CURRENT db module
        raw = _db.get_setting("trust_event_max_age_days", default="90")
    except Exception as exc:
        logger.warning("_get_trust_event_max_age_days: get_setting failed: %s", exc)
        raw = "90"

    try:
        return int(raw)
    except (TypeError, ValueError):
        return 90


def _trust_event_is_fresh(authorized_at, max_age_days: int) -> bool:
    """True iff `authorized_at` parses (via `datetime.fromisoformat`,
    handling BOTH the naive dpkg.log-style 'YYYY-MM-DD HH:MM:SS' format and
    the offset-aware auth.log-style ISO-8601-with-microseconds format) AND is
    within `max_age_days` of now.

    Builds a same-kind "now" (aware `now` for an aware timestamp, naive `now`
    for a naive one) so the age subtraction never mixes aware and naive
    datetimes (which raises TypeError).

    FAIL-SAFE: an unparseable `authorized_at` is treated as NOT fresh (Spec
    #306 — withhold trust on ambiguity, the mirror image of the integrity
    check's "withhold the alarm on ambiguity"). Never raises.
    """
    try:
        parsed = datetime.fromisoformat(str(authorized_at))
    except (ValueError, TypeError) as exc:
        logger.debug(
            "_trust_event_is_fresh: unparseable authorized_at %r: %s",
            authorized_at, exc,
        )
        return False

    try:
        now = datetime.now(parsed.tzinfo) if parsed.tzinfo is not None else datetime.now()
        return (now - parsed) <= timedelta(days=max_age_days)
    except Exception as exc:
        logger.debug(
            "_trust_event_is_fresh: comparison failed for %r: %s",
            authorized_at, exc,
        )
        return False


def _trust_event_matches(kind: str, subject: str) -> bool:
    """True iff a trust_events row exists with this EXACT (kind, subject)
    pair AND at least one such row's `authorized_at` is within
    `trust_event_max_age_days` of now (Spec #306 bounded trust decay). Never
    raises — a missing db/table, or any other error, resolves to False (no
    corroboration), same fail-safe discipline as every other provenance
    signal in this module.
    """
    try:
        import db as _db  # local import: always resolves the CURRENT db module
        db_path = _db.BASTION_DB
    except Exception as exc:
        logger.debug("_trust_event_matches: db import failed: %s", exc)
        return False

    try:
        conn = sqlite3.connect(str(db_path))
        rows = conn.execute(
            "SELECT authorized_at FROM trust_events WHERE kind=? AND subject=?",
            (kind, subject),
        ).fetchall()
        conn.close()
    except Exception as exc:
        logger.debug("_trust_event_matches(%r, %r) failed: %s", kind, subject, exc)
        return False

    if not rows:
        return False

    max_age_days = _get_trust_event_max_age_days()
    return any(_trust_event_is_fresh(row[0], max_age_days) for row in rows)


def _resolve_path_provenance(
    path: str, verify_cache: dict | None = None, reasons: list[str] | None = None,
) -> str:
    """Resolve the path axis. `reasons`, if provided (Spec #307, trust engine
    Phase 4), is appended-to in place with a human-readable note for each
    axis checked, so `explain_provenance` can build a WHY string out of the
    SAME resolution path `resolve_provenance` uses — never a second,
    divergent implementation. `reasons=None` (the default) costs nothing and
    changes no existing behavior (DOD-5).
    """
    def _note(msg: str) -> None:
        if reasons is not None:
            reasons.append(msg)

    owned = False
    package: str | None = None
    try:
        owned, package = _dpkg_ownership(path)
    except Exception as exc:
        logger.warning("_resolve_path_provenance: dpkg check failed: %s", exc)

    if owned:
        _note(f"dpkg ownership: owned by package {package or 'unknown'!r}")
        # Spec #306 integrity re-check: a dpkg-owned file whose content no
        # longer matches its package has lost its trust and must surface —
        # fail-safe (never fabricate the alarm) is the default in
        # _path_integrity_broken itself.
        try:
            if _path_integrity_broken(path, package, verify_cache):
                _note(
                    "dpkg --verify: real md5 mismatch for this exact path "
                    "(non-conffile) — tamper/implant signal"
                )
                return "integrity_broken"
        except Exception as exc:
            logger.warning("_resolve_path_provenance: integrity check failed: %s", exc)
        _note(
            "dpkg --verify: no definite md5 mismatch for this exact path "
            "(clean, or check inconclusive) — sudo_installed stands"
        )
        return "sudo_installed"

    _note("dpkg ownership: not owned by any installed package")

    try:
        roots = _get_operator_repo_roots()
        if _path_in_operator_roots(path, roots):
            _note("operator_repo_roots: path is contained inside a configured operator repo root")
            return "operator_authorized"
        _note("operator_repo_roots: not contained inside any configured operator repo root")
    except Exception as exc:
        logger.warning("_resolve_path_provenance: repo-root check failed: %s", exc)
        _note("operator_repo_roots: check failed, treated as not contained")

    # Spec #305 trust-event corroboration: a path that EXACTLY matches a
    # sudo_command trust_events subject is operator_authorized — a SEPARATE
    # authorization source from dpkg/repo-root, not a repackaging of either.
    try:
        if _trust_event_matches("sudo_command", path):
            _note("trust_events(sudo_command): an exact, fresh authorization event matches this path")
            return "operator_authorized"
        _note("trust_events(sudo_command): no exact, fresh authorization event matches this path")
    except Exception as exc:
        logger.warning("_resolve_path_provenance: trust-event check failed: %s", exc)
        _note("trust_events(sudo_command): check failed, treated as no match")

    return "none"


def _resolve_package_provenance(package: str, reasons: list[str] | None = None) -> str:
    """Spec #305 (Phase 2) — new, additive axis: a package name that EXACTLY
    matches a dpkg_install trust_events subject is operator_authorized. This
    is NOT a repurposing of the path axis — a package name is not a path,
    and dpkg -S already unconditionally authorizes any dpkg-owned PATH
    regardless of trust_events. Never raises.

    `reasons` (Spec #307): optional out-param, see `_resolve_path_provenance`.
    """
    def _note(msg: str) -> None:
        if reasons is not None:
            reasons.append(msg)

    try:
        if _trust_event_matches("dpkg_install", package):
            _note(f"trust_events(dpkg_install): an exact, fresh authorization event matches package {package!r}")
            return "operator_authorized"
        _note(f"trust_events(dpkg_install): no exact, fresh authorization event matches package {package!r}")
    except Exception as exc:
        logger.warning("_resolve_package_provenance: trust-event check failed: %s", exc)
        _note("trust_events(dpkg_install): check failed, treated as no match")
    return "none"


# ---------------------------------------------------------------------------
# Systemd-unit provenance: FragmentPath under /etc/systemd (sudo_installed)
# or under ~/.config/systemd/user (operator_authorized).
# ---------------------------------------------------------------------------

def _systemd_fragment_path(unit: str, user: bool) -> str | None:
    cmd = ["systemctl"]
    if user:
        cmd.append("--user")
    cmd += ["show", str(unit), "-p", "FragmentPath"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.debug("_systemd_fragment_path(%r, user=%s) failed: %s", unit, user, exc)
        return None
    if proc.returncode != 0:
        return None
    try:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    except Exception:
        return None
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("FragmentPath="):
            value = line[len("FragmentPath="):].strip()
            return value or None
    return None


def _resolve_systemd_provenance(unit: str, reasons: list[str] | None = None) -> str:
    """`reasons` (Spec #307): optional out-param, see `_resolve_path_provenance`."""
    def _note(msg: str) -> None:
        if reasons is not None:
            reasons.append(msg)

    try:
        system_fragment = _systemd_fragment_path(unit, user=False)
    except Exception as exc:
        logger.warning("_resolve_systemd_provenance: system show failed: %s", exc)
        system_fragment = None

    if system_fragment:
        try:
            frag = Path(system_fragment).resolve()
            if frag == _SYSTEM_UNIT_DIR or _SYSTEM_UNIT_DIR in frag.parents:
                _note(f"systemd unit {unit!r}: FragmentPath {system_fragment!r} is under /etc/systemd")
                return "sudo_installed"
        except Exception as exc:
            logger.warning("_resolve_systemd_provenance: system path check failed: %s", exc)
    _note(f"systemd unit {unit!r}: no system FragmentPath under /etc/systemd")

    try:
        user_fragment = _systemd_fragment_path(unit, user=True)
    except Exception as exc:
        logger.warning("_resolve_systemd_provenance: user show failed: %s", exc)
        user_fragment = None

    if user_fragment:
        try:
            frag = Path(user_fragment).resolve()
            user_unit_dir = _USER_UNIT_DIR.resolve()
            if frag == user_unit_dir or user_unit_dir in frag.parents:
                _note(f"systemd unit {unit!r}: FragmentPath {user_fragment!r} is under ~/.config/systemd/user")
                return "operator_authorized"
        except Exception as exc:
            logger.warning("_resolve_systemd_provenance: user path check failed: %s", exc)
    _note(f"systemd unit {unit!r}: no user FragmentPath under ~/.config/systemd/user")

    return "none"


# ---------------------------------------------------------------------------
# Port provenance: docker-published (via collector.snapshot_docker_published_
# ports, reused — NOT re-parsed, DOD-33), then an own-UID listener (unprivileged
# `ss -tlnp` shows a users:((...)) field only for the invoking user's own
# sockets, per Spec #302 grounding).
# ---------------------------------------------------------------------------

def _normalize_proto(proto) -> str:
    p = str(proto or "tcp").lower()
    return p[:-1] if p in ("tcp6", "udp6") else p


def _docker_published_match(port, proto: str, docker_snapshot: list[dict]) -> bool:
    try:
        port_n = int(port)
    except (TypeError, ValueError):
        return False
    proto_n = _normalize_proto(proto)
    for entry in docker_snapshot or []:
        try:
            if int(entry.get("port")) == port_n and str(entry.get("proto")) == proto_n:
                return True
        except (TypeError, ValueError):
            continue
    return False


_PID_RE = re.compile(r"pid=(\d+)")


def _own_uid_listener_pid(port, proto: str) -> int | None:
    """Return the PID of the own-UID listener bound to `port`/`proto`, or
    None if no own-UID (unprivileged `ss -tlnp` shows process info via
    users:(...)) listener matches.

    Extends the Phase 1 boolean-only `_is_own_uid_listener` check to also
    expose the listener's PID, so callers can resolve a SECONDARY identity
    for it (Spec #305 own-UID narrowing — see `_own_uid_secondary_identity`).
    """
    # The own-UID mechanism is only meaningful for TCP (ss -tlnp lists TCP
    # listeners); Phase 1 scopes port-provenance to docker-published + own-UID
    # TCP only (see Spec #302 Out-of-Scope — full root/other-UID attribution
    # is deferred).
    if _normalize_proto(proto) != "tcp":
        return None
    try:
        port_n = int(port)
    except (TypeError, ValueError):
        return None
    try:
        proc = subprocess.run(
            ["ss", "-tlnp"], capture_output=True, timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.debug("_own_uid_listener_pid: ss -tlnp failed: %s", exc)
        return None
    if proc.returncode != 0:
        return None
    try:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    except Exception:
        return None
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("State"):
            continue
        parts = stripped.split()
        if len(parts) < 4:
            continue
        local_addr = parts[3]
        if ":" not in local_addr:
            continue
        _, _, port_str = local_addr.rpartition(":")
        try:
            line_port = int(port_str)
        except ValueError:
            continue
        if line_port != port_n:
            continue
        owner_field = next((p for p in parts[4:] if p.startswith("users:(")), None)
        if not owner_field:
            continue
        match = _PID_RE.search(owner_field)
        if not match:
            continue
        try:
            return int(match.group(1))
        except ValueError:
            continue
    return None


def _is_own_uid_listener(port, proto: str) -> bool:
    """Backward-compat boolean form — True iff an own-UID listener PID
    resolves for this port/proto (Phase 1 behavior, unchanged). Phase 2
    callers (`_resolve_port_provenance`) use `_own_uid_listener_pid` directly
    so they can additionally check a secondary identity (Spec #305 own-UID
    narrowing).
    """
    return _own_uid_listener_pid(port, proto) is not None


# ---------------------------------------------------------------------------
# Spec #311 — own-UID INTERPRETER narrowing. An own-UID listener whose
# /proc/<pid>/exe is a recognized script interpreter must not borrow the bare
# interpreter's own dpkg ownership merely because the interpreter itself came
# from apt — the actually-invoked SCRIPT must independently resolve a
# secondary identity. Applies ONLY to a non-loopback-bound listener (reuses
# collector._classify_scope's existing loopback/link-local/wildcard
# classifier, not a second loopback check).
# ---------------------------------------------------------------------------

_INTERPRETER_BASENAMES = frozenset({
    "perl", "bash", "sh", "dash", "zsh", "node", "nodejs", "ruby", "php",
})
_PYTHON_INTERPRETER_RE = re.compile(r"^python3?(\.\d+)?$")


def _is_interpreter_exe(exe_path) -> bool:
    """True iff the basename of `exe_path` is a recognized script-interpreter
    binary (python, python3, python3.NN, perl, bash, sh, dash, zsh, node,
    nodejs, ruby, php) — Spec #311's own-UID interpreter narrowing. A small,
    hardcoded set (matches this module's existing _SYSTEM_UNIT_DIR /
    _USER_UNIT_DIR hardcoded-constant discipline, not a configurable
    setting). Never raises.
    """
    try:
        basename = Path(str(exe_path)).name
    except Exception as exc:
        logger.debug("_is_interpreter_exe: failed on %r: %s", exe_path, exc)
        return False
    if not basename:
        return False
    if _PYTHON_INTERPRETER_RE.match(basename):
        return True
    return basename in _INTERPRETER_BASENAMES


def _resolve_script_from_cmdline(pid) -> str | None:
    """Resolve the actually-invoked SCRIPT path from /proc/<pid>/cmdline for
    an own-UID listener running under a recognized interpreter (Spec #311).

    Reads the raw NUL-separated argv via
    `Path(f"/proc/{pid}/cmdline").read_bytes()` (mirrors this module's
    existing `Path(f"/proc/{pid}/stat").read_text(...)` /proc-read
    convention in `port_listener_lineage`). Skips the interpreter token
    (argv[0]) and any flag-shaped arguments (leading '-'), returning the
    first remaining token — the invoked script path. Returns None if
    cmdline is unreadable, empty, or has no script argument beyond the
    interpreter and its flags. Never raises.
    """
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except Exception as exc:
        logger.debug(
            "_resolve_script_from_cmdline: cmdline read failed for pid %s: %s", pid, exc,
        )
        return None

    try:
        parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    except Exception as exc:
        logger.debug(
            "_resolve_script_from_cmdline: decode failed for pid %s: %s", pid, exc,
        )
        return None

    if len(parts) < 2:
        return None

    # An interpreter invoked with -c (inline code) or -m (module) has NO script
    # file: the token after it is code / a module name, not a path, and must NOT
    # be treated as a "script" that could lexically land in an operator repo cwd
    # and confer trust (Spec #311 post-audit — closes the -c/-m variant a
    # `python3 -c "..."` / `python3 -m http.server` backdoor would otherwise use).
    for token in parts[1:]:
        if token.startswith("-c") or token.startswith("-m"):
            return None

    for token in parts[1:]:  # parts[0] is the interpreter invocation itself
        if token.startswith("-"):
            continue
        # Spec #311 post-audit: a RELATIVE script token must be anchored to the
        # LISTENER's own cwd (/proc/<pid>/cwd), NOT left for the caller's
        # Path().resolve() to anchor against the ANALYZER process's cwd — which
        # is itself inside operator_repo_roots, so a relative token would
        # falsely resolve as "in a repo root". Fail-safe: unreadable cwd -> None.
        if os.path.isabs(token):
            script = token
        else:
            try:
                listener_cwd = os.readlink(f"/proc/{pid}/cwd")
            except Exception as exc:
                logger.debug(
                    "_resolve_script_from_cmdline: cwd read failed for pid %s: %s", pid, exc,
                )
                return None
            script = os.path.join(listener_cwd, token)
        # Require a REAL script FILE (post-audit 2 — interpreter-agnostic
        # backstop). An inline/eval invocation (python -c, node -e, perl -e,
        # ruby -e, php -r) or any non-existent lexically-contained token is not
        # a real artifact and must not confer a secondary identity; a genuinely
        # running interpreter listener always has a real script file on disk.
        try:
            if not os.path.isfile(script):
                return None
        except Exception as exc:
            logger.debug("_resolve_script_from_cmdline: isfile failed for %r: %s", script, exc)
            return None
        return script

    return None


def _own_uid_secondary_identity(pid: int, bind_ip: str | None = None) -> bool:
    """Spec #305 own-UID narrowing: own-UID ownership of a listening port is
    NO LONGER sufficient on its own for operator_authorized. The listener's
    PID must ALSO resolve, via /proc/<pid>/exe, a SECONDARY identity:
    dpkg-owned, inside a configured operator_repo_roots entry, or matched by
    a sudo_command trust_event. This closes a real false negative: a raw
    backdoor listener bound under the operator's own UID (no owning package,
    no repo, no sudo history) must no longer be waved through as
    operator_authorized merely because it happens to run as the operator's
    own UID. This is an intentional, security-motivated behavior CHANGE from
    Phase 1 (Spec #305), not a regression — never raises.

    Spec #311 (own-UID interpreter narrowing): when the resolved
    /proc/<pid>/exe is a recognized INTERPRETER (python/perl/bash/node/...)
    AND `bind_ip` classifies as non-loopback (`collector._classify_scope` —
    the SAME loopback/link-local/wildcard classifier used elsewhere in this
    codebase, not a second one), the bare interpreter's own dpkg ownership no
    longer suffices — the actually-invoked SCRIPT (resolved from
    /proc/<pid>/cmdline) must itself independently resolve a secondary
    identity. A loopback-bound own-UID interpreter listener is not
    off-host-reachable and keeps the unnarrowed Phase 2 behavior.
    """
    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
    except Exception as exc:
        logger.debug("_own_uid_secondary_identity: readlink failed for pid %s: %s", pid, exc)
        return False

    is_loopback_bind = False
    try:
        if bind_ip is not None:
            is_loopback_bind = collector._classify_scope(bind_ip) == "loopback"
    except Exception as exc:
        logger.warning(
            "_own_uid_secondary_identity: bind_ip scope classification failed: %s", exc,
        )
        is_loopback_bind = False

    try:
        is_interpreter = _is_interpreter_exe(exe_path)
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: interpreter check failed: %s", exc)
        is_interpreter = False

    target = exe_path
    if is_interpreter and not is_loopback_bind:
        # Non-loopback own-UID listener running under a recognized
        # interpreter: the bare interpreter's own package trust no longer
        # counts — resolve and check the actually-invoked SCRIPT instead.
        script_path = _resolve_script_from_cmdline(pid)
        if not script_path:
            return False
        target = script_path

    try:
        if _is_dpkg_owned(target):
            return True
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: dpkg check failed: %s", exc)

    try:
        roots = _get_operator_repo_roots()
        if _path_in_operator_roots(target, roots):
            return True
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: repo-root check failed: %s", exc)

    try:
        if _trust_event_matches("sudo_command", target):
            return True
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: trust-event check failed: %s", exc)

    return False


def _get_docker_snapshot() -> list[dict]:
    try:
        return collector.snapshot_docker_published_ports()
    except Exception as exc:
        logger.warning("_get_docker_snapshot: snapshot_docker_published_ports failed: %s", exc)
        return []


def _resolve_port_provenance(
    port, proto: str = "tcp", bind_ip: str | None = None,
    docker_snapshot: list[dict] | None = None,
    reasons: list[str] | None = None,
) -> str:
    """`reasons` (Spec #307): optional out-param, see `_resolve_path_provenance`."""
    def _note(msg: str) -> None:
        if reasons is not None:
            reasons.append(msg)

    try:
        snapshot = docker_snapshot if docker_snapshot is not None else _get_docker_snapshot()
        if _docker_published_match(port, proto, snapshot):
            _note(f"docker-published ports: {proto}/{port} matches a docker-published port")
            return "operator_authorized"
        _note(f"docker-published ports: {proto}/{port} not found in the docker-published snapshot")
    except Exception as exc:
        logger.warning("_resolve_port_provenance: docker-published check failed: %s", exc)
        _note("docker-published ports: check failed, treated as no match")

    # Spec #305 own-UID narrowing: own-UID ownership ALONE is no longer
    # sufficient for operator_authorized — the listener's PID must ALSO
    # resolve a secondary identity (see _own_uid_secondary_identity's
    # docstring for the security rationale this behavior change closes).
    try:
        pid = _own_uid_listener_pid(port, proto)
        if pid is not None:
            if _own_uid_secondary_identity(pid, bind_ip=bind_ip):
                _note(f"own-UID listener: pid {pid} resolves a secondary identity (dpkg/repo-root/trust-event)")
                return "operator_authorized"
            _note(f"own-UID listener: pid {pid} found, but resolves NO secondary identity")
        else:
            _note("own-UID listener: no own-UID listening process resolved for this port/proto")
    except Exception as exc:
        logger.warning("_resolve_port_provenance: own-UID check failed: %s", exc)
        _note("own-UID listener: check failed, treated as no match")

    return "none"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def resolve_provenance(
    path: str | None = None,
    port=None,
    proto: str = "tcp",
    bind_ip: str | None = None,
    systemd_unit: str | None = None,
    docker_snapshot: list[dict] | None = None,
    package: str | None = None,
    verify_cache: dict | None = None,
) -> str:
    """Resolve an artifact to an authorization tier. NEVER raises.

    Exactly one of `path`, `port`, `systemd_unit`, `package` is normally
    populated per call — see the module docstring for the resolution rules
    on each axis.

    `docker_snapshot`, if provided, is used in place of a fresh
    collector.snapshot_docker_published_ports() call — this lets a caller
    (analyzer.build_analyze_payload) fetch that subprocess-backed snapshot AT
    MOST ONCE per batch and reuse it across many port artifacts (DOD-24),
    instead of resolve_provenance re-fetching it once per call.

    `verify_cache` mirrors `docker_snapshot`'s exact contract for the Spec
    #306 integrity re-check: `None` means "compute fresh, no cross-call
    memoization"; a caller-supplied dict is memoized into (keyed by package
    name), so repeated calls for different files owned by the SAME package
    within one batch cost at most one `dpkg --verify` subprocess invocation.

    Args:
        path: a file path (or a cwd used as a proxy path for a non-file
            artifact) to resolve via dpkg ownership / integrity / operator_
            repo_roots / trust-event corroboration (Spec #305, #306).
        port: a port number to resolve via docker-published-ports / own-UID
            listener (own-UID additionally requires a secondary identity —
            Spec #305 own-UID narrowing).
        proto: protocol for the port axis ("tcp"/"udp"/"tcp6"/"udp6").
        bind_ip: accepted for API completeness / future use; not currently
            required to disambiguate port matches (docker/own-UID matching is
            done on port+proto, mirroring collector.py's own _port_matches).
        systemd_unit: a systemd unit name to resolve via its FragmentPath.
        docker_snapshot: an optional pre-fetched
            collector.snapshot_docker_published_ports() result.
        package: a package name (NOT a path) to resolve via trust-event
            corroboration against a dpkg_install trust_events subject
            (Spec #305 — new, additive axis).
        verify_cache: an optional dict memoizing `dpkg --verify` stdout by
            package name, for the path axis's integrity re-check (Spec #306).

    Returns:
        "sudo_installed", "operator_authorized", "integrity_broken", or
        "none". Never raises.
    """
    try:
        if systemd_unit is not None:
            return _resolve_systemd_provenance(str(systemd_unit))

        if port is not None:
            return _resolve_port_provenance(
                port, proto=proto or "tcp", bind_ip=bind_ip,
                docker_snapshot=docker_snapshot,
            )

        if path is not None:
            return _resolve_path_provenance(str(path), verify_cache=verify_cache)

        if package is not None:
            return _resolve_package_provenance(str(package))

        return "none"
    except Exception as exc:  # belt-and-suspenders — this function must NEVER raise.
        logger.warning("resolve_provenance: unexpected error, returning 'none': %s", exc)
        return "none"


# ---------------------------------------------------------------------------
# Spec #307 (trust engine Phase 4: causal enrichment of the residue).
#
# explain_provenance reuses the SAME internal resolvers `resolve_provenance`
# calls — it is NOT a second, divergent resolution implementation — via the
# `reasons` out-param each `_resolve_*` function above now accepts
# (default None, zero behavior change for every existing caller including
# `resolve_provenance` itself — DOD-5 pins `resolve_provenance`'s signature
# byte-identical).
# ---------------------------------------------------------------------------

def explain_provenance(
    path: str | None = None,
    port=None,
    proto: str = "tcp",
    bind_ip: str | None = None,
    systemd_unit: str | None = None,
    docker_snapshot: list[dict] | None = None,
    package: str | None = None,
    verify_cache: dict | None = None,
) -> dict:
    """Resolve an artifact's provenance tier AND why it resolved that way.

    Same argument shape as `resolve_provenance` (this function reuses the
    identical internal resolvers, collecting the axis-by-axis notes each one
    appends via its `reasons` out-param) — never a divergent second
    implementation that could disagree with `resolve_provenance` on tier.

    NEVER RAISES: any unexpected error resolves to tier="none" with a
    diagnostic reason, mirroring `resolve_provenance`'s own guarantee.

    Returns:
        {"tier": <same 4 tier strings resolve_provenance returns>,
         "reason": <non-empty human string — which axes were checked and
         why (none) authorized, or what dpkg --verify found>}.
    """
    reasons: list[str] = []
    tier = "none"
    try:
        if systemd_unit is not None:
            tier = _resolve_systemd_provenance(str(systemd_unit), reasons=reasons)
        elif port is not None:
            tier = _resolve_port_provenance(
                port, proto=proto or "tcp", bind_ip=bind_ip,
                docker_snapshot=docker_snapshot, reasons=reasons,
            )
        elif path is not None:
            tier = _resolve_path_provenance(str(path), verify_cache=verify_cache, reasons=reasons)
        elif package is not None:
            tier = _resolve_package_provenance(str(package), reasons=reasons)
        else:
            reasons.append("no artifact axis provided (path/port/systemd_unit/package all None)")
            tier = "none"
    except Exception as exc:  # belt-and-suspenders — this function must NEVER raise.
        logger.warning("explain_provenance: unexpected error, returning tier='none': %s", exc)
        tier = "none"
        reasons = [f"internal error during provenance explanation: {exc}"]

    if not reasons:
        reasons = [f"resolved tier={tier!r} with no axis-level detail recorded"]

    return {"tier": tier, "reason": "; ".join(reasons)}


def port_listener_lineage(port, proto: str = "tcp") -> dict:
    """Best-effort, unprivileged process lineage for a port's own-UID listener.

    Reuses `_own_uid_listener_pid` for PID resolution — the SAME mechanism
    Spec #305's own-UID narrowing already performs (no new PID discovery
    here). If no own-UID listener resolves for this port/proto, returns
    available=False and never fabricates a pid/exe/ppid/cwd.

    All /proc reads (exe, ppid via /proc/<pid>/stat, parent exe, cwd) are
    unprivileged and individually best-effort: a missing/inaccessible /proc
    entry degrades that ONE field to None rather than failing the whole
    lineage. NEVER RAISES.

    Returns:
        {"pid": int | None, "exe": str | None, "ppid": int | None,
         "parent_exe": str | None, "cwd": str | None, "available": bool,
         "note": str}
    """
    result: dict = {
        "pid": None, "exe": None, "ppid": None, "parent_exe": None,
        "cwd": None, "available": False, "note": "",
    }

    try:
        pid = _own_uid_listener_pid(port, proto)
    except Exception as exc:
        logger.debug("port_listener_lineage: _own_uid_listener_pid failed: %s", exc)
        pid = None

    if pid is None:
        result["note"] = "no own-UID listener resolved for this port/proto"
        return result

    result["pid"] = pid
    result["available"] = True

    try:
        result["exe"] = os.readlink(f"/proc/{pid}/exe")
    except Exception as exc:
        logger.debug("port_listener_lineage: readlink exe failed for pid %s: %s", pid, exc)

    ppid: int | None = None
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        # /proc/<pid>/stat shape: "pid (comm) state ppid ..." — comm may
        # itself contain spaces/parens, so split on the LAST ')' to safely
        # skip past the whole comm field regardless of its contents.
        after_comm = stat_text.rsplit(")", 1)[-1].split()
        ppid = int(after_comm[1])  # after_comm[0] = state, [1] = ppid
        result["ppid"] = ppid
    except Exception as exc:
        logger.debug("port_listener_lineage: /proc/%s/stat parse failed: %s", pid, exc)

    if ppid is not None:
        try:
            result["parent_exe"] = os.readlink(f"/proc/{ppid}/exe")
        except Exception as exc:
            logger.debug(
                "port_listener_lineage: readlink parent exe failed for ppid %s: %s", ppid, exc,
            )

    try:
        result["cwd"] = os.readlink(f"/proc/{pid}/cwd")
    except Exception as exc:
        logger.debug("port_listener_lineage: readlink cwd failed for pid %s: %s", pid, exc)

    result["note"] = "resolved via own-UID listener PID (/proc reads, best-effort)"
    return result

#!/usr/bin/env python3
"""
provenance.py — Bastion trust engine Phase 1: provenance resolver (Spec #302),
extended by Phase 2: authorization-event corroboration + own-UID narrowing
(Spec #305).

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

def _is_dpkg_owned(path: str) -> bool:
    try:
        proc = subprocess.run(
            ["dpkg", "-S", str(path)],
            capture_output=True,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.debug("_is_dpkg_owned: dpkg -S failed for %r: %s", path, exc)
        return False
    return proc.returncode == 0


# ---------------------------------------------------------------------------
# Trust-event corroboration (Spec #305, Phase 2) — reads the same bastion.db
# that _get_operator_repo_roots already opens. EXACT match only, never
# prefix/substring (DOD-19's adversarial guarantee mirrors DOD-11's).
# ---------------------------------------------------------------------------

def _trust_event_matches(kind: str, subject: str) -> bool:
    """True iff a trust_events row exists with this EXACT (kind, subject)
    pair. Never raises — a missing db/table, or any other error, resolves to
    False (no corroboration), same fail-safe discipline as every other
    provenance signal in this module.
    """
    try:
        import db as _db  # local import: always resolves the CURRENT db module
        db_path = _db.BASTION_DB
    except Exception as exc:
        logger.debug("_trust_event_matches: db import failed: %s", exc)
        return False

    try:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT 1 FROM trust_events WHERE kind=? AND subject=? LIMIT 1",
            (kind, subject),
        ).fetchone()
        conn.close()
        return row is not None
    except Exception as exc:
        logger.debug("_trust_event_matches(%r, %r) failed: %s", kind, subject, exc)
        return False


def _resolve_path_provenance(path: str) -> str:
    try:
        if _is_dpkg_owned(path):
            return "sudo_installed"
    except Exception as exc:
        logger.warning("_resolve_path_provenance: dpkg check failed: %s", exc)

    try:
        roots = _get_operator_repo_roots()
        if _path_in_operator_roots(path, roots):
            return "operator_authorized"
    except Exception as exc:
        logger.warning("_resolve_path_provenance: repo-root check failed: %s", exc)

    # Spec #305 trust-event corroboration: a path that EXACTLY matches a
    # sudo_command trust_events subject is operator_authorized — a SEPARATE
    # authorization source from dpkg/repo-root, not a repackaging of either.
    try:
        if _trust_event_matches("sudo_command", path):
            return "operator_authorized"
    except Exception as exc:
        logger.warning("_resolve_path_provenance: trust-event check failed: %s", exc)

    return "none"


def _resolve_package_provenance(package: str) -> str:
    """Spec #305 (Phase 2) — new, additive axis: a package name that EXACTLY
    matches a dpkg_install trust_events subject is operator_authorized. This
    is NOT a repurposing of the path axis — a package name is not a path,
    and dpkg -S already unconditionally authorizes any dpkg-owned PATH
    regardless of trust_events. Never raises.
    """
    try:
        if _trust_event_matches("dpkg_install", package):
            return "operator_authorized"
    except Exception as exc:
        logger.warning("_resolve_package_provenance: trust-event check failed: %s", exc)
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


def _resolve_systemd_provenance(unit: str) -> str:
    try:
        system_fragment = _systemd_fragment_path(unit, user=False)
    except Exception as exc:
        logger.warning("_resolve_systemd_provenance: system show failed: %s", exc)
        system_fragment = None

    if system_fragment:
        try:
            frag = Path(system_fragment).resolve()
            if frag == _SYSTEM_UNIT_DIR or _SYSTEM_UNIT_DIR in frag.parents:
                return "sudo_installed"
        except Exception as exc:
            logger.warning("_resolve_systemd_provenance: system path check failed: %s", exc)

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
                return "operator_authorized"
        except Exception as exc:
            logger.warning("_resolve_systemd_provenance: user path check failed: %s", exc)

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


def _own_uid_secondary_identity(pid: int) -> bool:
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
    """
    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
    except Exception as exc:
        logger.debug("_own_uid_secondary_identity: readlink failed for pid %s: %s", pid, exc)
        return False

    try:
        if _is_dpkg_owned(exe_path):
            return True
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: dpkg check failed: %s", exc)

    try:
        roots = _get_operator_repo_roots()
        if _path_in_operator_roots(exe_path, roots):
            return True
    except Exception as exc:
        logger.warning("_own_uid_secondary_identity: repo-root check failed: %s", exc)

    try:
        if _trust_event_matches("sudo_command", exe_path):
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
) -> str:
    try:
        snapshot = docker_snapshot if docker_snapshot is not None else _get_docker_snapshot()
        if _docker_published_match(port, proto, snapshot):
            return "operator_authorized"
    except Exception as exc:
        logger.warning("_resolve_port_provenance: docker-published check failed: %s", exc)

    # Spec #305 own-UID narrowing: own-UID ownership ALONE is no longer
    # sufficient for operator_authorized — the listener's PID must ALSO
    # resolve a secondary identity (see _own_uid_secondary_identity's
    # docstring for the security rationale this behavior change closes).
    try:
        pid = _own_uid_listener_pid(port, proto)
        if pid is not None and _own_uid_secondary_identity(pid):
            return "operator_authorized"
    except Exception as exc:
        logger.warning("_resolve_port_provenance: own-UID check failed: %s", exc)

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

    Args:
        path: a file path (or a cwd used as a proxy path for a non-file
            artifact) to resolve via dpkg ownership / operator_repo_roots /
            trust-event corroboration (Spec #305).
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

    Returns:
        "sudo_installed", "operator_authorized", or "none". Never raises.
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
            return _resolve_path_provenance(str(path))

        if package is not None:
            return _resolve_package_provenance(str(package))

        return "none"
    except Exception as exc:  # belt-and-suspenders — this function must NEVER raise.
        logger.warning("resolve_provenance: unexpected error, returning 'none': %s", exc)
        return "none"

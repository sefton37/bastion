"""
test_provenance.py — Provenance resolver tests for Bastion Spec #302
(trust engine Phase 1: provenance-based suppression gate), extended by
Spec #305 (trust engine Phase 2: authorization tap + own-UID narrowing).

DoD coverage (Phase 1, Spec #302 — unmodified except the one rewrite noted):
  test_resolve_provenance_dpkg_owned_path_is_sudo_installed              -> DOD-3
  test_resolve_provenance_system_systemd_unit_is_sudo_installed          -> DOD-4
  test_resolve_provenance_user_systemd_unit_is_operator_authorized       -> DOD-5
  test_resolve_provenance_path_in_operator_repo_root_is_operator_authorized -> DOD-6
  test_resolve_provenance_docker_published_port_is_operator_authorized  -> DOD-7
  test_resolve_provenance_own_uid_listener_is_operator_authorized       -> DOD-8 (Phase 1) /
                                                                           DOD-21 (Phase 2, REWRITTEN fixture)
  test_resolve_provenance_scratch_path_is_none                         -> DOD-9
  test_resolve_provenance_unowned_listener_is_none                     -> DOD-10
  test_resolve_provenance_default_empty_roots_does_not_authorize_home_dir -> DOD-11 (adversarial)
  test_resolve_provenance_never_raises_on_garbage_input                -> DOD-12
  test_resolve_provenance_never_raises_on_subprocess_error             -> DOD-13
  test_resolve_provenance_repo_root_prefix_lookalike_is_none           -> extra (DOD-2 count, adversarial)

DoD coverage (Phase 2, Spec #305 — new):
  test_resolve_provenance_path_corroborated_by_trust_event_is_operator_authorized    -> DOD-17
  test_resolve_provenance_package_corroborated_by_trust_event_is_operator_authorized -> DOD-18
  test_resolve_provenance_trust_event_subject_prefix_lookalike_is_none              -> DOD-19 (adversarial)
  test_resolve_provenance_own_uid_listener_without_secondary_identity_is_none       -> DOD-22 (adversarial)

DoD coverage (Phase 3, Spec #306 — new: integrity re-check + bounded trust decay):
  test_resolve_provenance_dpkg_owned_file_md5_mismatch_is_integrity_broken               -> DOD-10
  test_resolve_provenance_conffile_md5_mismatch_stays_sudo_installed                     -> DOD-11 (adversarial)
  test_resolve_provenance_dpkg_verify_subprocess_error_keeps_sudo_installed              -> DOD-12 (adversarial)
  test_resolve_provenance_dpkg_verify_missing_line_keeps_sudo_installed                  -> DOD-13 (adversarial)
  test_resolve_provenance_dpkg_verify_unchecked_marker_keeps_sudo_installed               -> DOD-14 (adversarial)
  test_resolve_provenance_other_file_same_package_mismatch_does_not_flip_target           -> DOD-15 (adversarial)
  test_resolve_provenance_verify_cache_reused_across_calls_same_invocation               -> DOD-16 (performance)
  test_resolve_provenance_trust_event_within_max_age_corroborates                        -> DOD-17 (decay)
  test_resolve_provenance_trust_event_older_than_max_age_does_not_corroborate             -> DOD-18 (adversarial, decay)
  test_resolve_provenance_trust_event_unparseable_timestamp_does_not_corroborate          -> DOD-19 (adversarial, decay)
  test_resolve_provenance_own_uid_secondary_identity_stale_trust_event_does_not_corroborate -> DOD-19B (adversarial, 3rd call site)

DoD coverage (Spec #311 — trust-tap authenticity, own-UID interpreter
narrowing; extends _own_uid_secondary_identity with a `bind_ip`-gated
narrowing for interpreter executables):
  test_own_uid_listener_nonloopback_bare_interpreter_is_none            -> DOD-12 (HARD CONSTRAINT, adversarial)
  test_own_uid_listener_nonloopback_script_in_repo_root                 -> DOD-13 (differential counterweight)
  test_own_uid_listener_loopback_stays_operator_authorized              -> DOD-14 (loopback carve-out)
  test_resolve_provenance_own_uid_listener_is_operator_authorized       -> DOD-15 (Spec #305 continuity, REWRITTEN fixture)
  test_resolve_provenance_own_uid_listener_without_secondary_identity_is_none -> DOD-15 (Spec #305 continuity, fixture unaffected)

Fails pre-implementation with an AssertionError (the OLD Spec #305
mechanism still grants trust on the bare interpreter's own dpkg ownership,
with no script-resolution narrowing at all) rather than an AttributeError —
`_own_uid_secondary_identity` already exists; Spec #311 changes ITS
BEHAVIOR, not its existence.

All tests MUST FAIL before provenance.py exists (ModuleNotFoundError), or —
for the Phase 2 tests — before db.py creates the trust_events table
(sqlite3.OperationalError: no such table) or before resolve_provenance
implements the new `package` param / trust-event corroboration / own-UID
secondary-identity narrowing described below. The Phase 3 tests MUST FAIL
before the new "integrity_broken" tier, the `verify_cache` parameter, and
trust-event-corroboration decay are implemented (either a plain assertion
failure on tier/count, or a TypeError from the not-yet-existing
`verify_cache` keyword — both are the expected pre-implementation red state).

API CONTRACT this test file establishes for provenance.py (TDD: tests define
the interface the implementer builds against):

    def resolve_provenance(
        path: str | None = None,
        port: int | None = None,
        proto: str = "tcp",
        bind_ip: str | None = None,
        systemd_unit: str | None = None,
    ) -> str:
        '''Returns exactly one of "sudo_installed", "operator_authorized",
        "none". NEVER raises, on any input or any internal error.'''

Exactly one "artifact axis" is normally populated per call:
  - path: a file path -> dpkg ownership (sudo_installed), else containment
    inside a configured operator_repo_roots entry (operator_authorized),
    else "none".
  - systemd_unit: a systemd unit name -> classify by its FragmentPath
    directory: under /etc/systemd -> sudo_installed; under
    ~/.config/systemd/user -> operator_authorized.
  - port (+proto, +bind_ip): a listening/published port -> docker-published
    (operator_authorized) or an own-UID listener (operator_authorized, via
    unprivileged `ss -tlnp` showing process info only for this UID's own
    sockets), else "none".

All subprocess use (dpkg -S, systemctl show / systemctl --user show, `ss
-tlnp`, and — transitively, via collector.snapshot_docker_published_ports —
`docker ps`) is mocked in every test below via `subprocess.run`, so these
tests are deterministic and require no real dpkg/systemd/docker/ss state.
Mocking at the `subprocess.run` boundary (rather than mocking
collector.snapshot_docker_published_ports directly) works regardless of
whether provenance.py reaches the docker signal via `import collector;
collector.snapshot_docker_published_ports()` or
`from collector import snapshot_docker_published_ports` — both styles
bottom out in collector.py's own `subprocess.run(["docker", "ps", ...])`
call.

PUBLIC-REPO HYGIENE: no real operator home path, email, or fleet IP is
hardcoded anywhere in this file. Home-relative paths are derived via
Path.home(); tailnet-shaped IPs use the generic placeholder 100.64.0.10
(already used elsewhere in this test suite, see test_collector.py).
"""

import json
import os
import subprocess
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_provenance():
    """Import provenance module fresh.

    Also drops cached db/collector modules so a test's BASTION_BASE_DIR
    monkeypatch (set before calling this helper) is picked up by db.py's
    module-level BASE_DIR computation on the next import.

    Raises ModuleNotFoundError if provenance.py is absent — the expected
    pre-implementation TDD red state.
    """
    for mod_name in ("provenance", "db", "collector"):
        if mod_name in sys.modules:
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import provenance
    return provenance


def _make_run_mock(
    *,
    dpkg_stdout: bytes = b"",
    dpkg_rc: int = 1,
    dpkg_verify_stdout: bytes = b"",
    dpkg_verify_rc: int = 0,
    systemctl_system_stdout: bytes = b"FragmentPath=\n",
    systemctl_system_rc: int = 1,
    systemctl_user_stdout: bytes = b"FragmentPath=\n",
    systemctl_user_rc: int = 1,
    docker_stdout: bytes = b"",
    docker_rc: int = 1,
    ss_stdout: bytes = b"",
    ss_rc: int = 0,
):
    """Build a subprocess.run side_effect fake dispatching on command shape.

    Matches by substring on the joined command string, so this works
    regardless of exact flag ordering or capture_output/text kwargs.
    Defaults are all "nothing found" (safe, non-authorizing) so a test only
    needs to override the ONE signal it cares about.

    Returns bytes stdout, matching this codebase's existing subprocess
    convention (collector.snapshot_docker_published_ports,
    analyzer._get_prompt_template_version).

    Spec #306 (flagged decision #6): `dpkg --verify` is matched BEFORE the
    generic `"dpkg"` branch (which would otherwise also match `dpkg -S`), via
    a distinct `dpkg_verify_stdout`/`dpkg_verify_rc` pair, so a test can
    control the ownership-resolution (`dpkg -S`) and integrity-check
    (`dpkg --verify`) signals independently. Default dpkg_verify_rc=0 /
    dpkg_verify_stdout=b"" mirrors the live-grounded "clean, no problem
    lines" case (Spec #306 §4 grounding) so a test that doesn't care about
    integrity is unaffected by the new check.
    """
    def _run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "--verify" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, dpkg_verify_rc, stdout=dpkg_verify_stdout, stderr=b"")
        if "dpkg" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, dpkg_rc, stdout=dpkg_stdout, stderr=b"")
        if "systemctl" in cmd_str and "--user" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, systemctl_user_rc, stdout=systemctl_user_stdout, stderr=b"")
        if "systemctl" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, systemctl_system_rc, stdout=systemctl_system_stdout, stderr=b"")
        if "docker" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, docker_rc, stdout=docker_stdout, stderr=b"")
        if cmd_str.strip().startswith("ss") or cmd_str.strip().split(" ")[0].endswith("ss"):
            return subprocess.CompletedProcess(
                cmd, ss_rc, stdout=ss_stdout, stderr=b"")
        # Unmatched command shape — fail safe (not found), never raise.
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not mocked")
    return _run


# ss -tlnp output: port 8642 has an own-UID owner (users:(...) present);
# port 9999 has NO owner shown — the exact distinction unprivileged `ss -tlnp`
# makes between the invoking user's own sockets and other-UID/root sockets
# (confirmed live behavior, see spec #302 grounding).
_SS_MIXED_OUTPUT = (
    b"State   Recv-Q  Send-Q     Local Address:Port      Peer Address:Port   Process\n"
    b"LISTEN  0       128            0.0.0.0:8642              0.0.0.0:*      "
    b"users:((\"python3\",pid=4242,fd=23))\n"
    b"LISTEN  0       128            0.0.0.0:9999              0.0.0.0:*\n"
)


def _seed_operator_repo_roots(tmp_path: Path, roots: list) -> Path:
    """Create a fresh isolated bastion.db under tmp_path with
    operator_repo_roots explicitly set to `roots` (a list of path strings,
    JSON-encoded). Returns the db path.

    Uses INSERT OR REPLACE so this works whether or not db.py's
    SETTINGS_DEFAULTS already carries the 'operator_repo_roots' key.
    """
    import db as _db
    db_path = tmp_path / "bastion.db"
    _db.init_bastion_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
        ("operator_repo_roots", json.dumps([str(r) for r in roots])),
    )
    conn.commit()
    conn.close()
    return db_path


def _seed_trust_event(
    tmp_path: Path,
    kind: str,
    subject: str,
    authorized_at: str = "2026-07-04T00:00:00-05:00",
    source_file: str = "/var/log/auth.log",
) -> Path:
    """Create (or reuse) an isolated bastion.db under tmp_path and insert one
    trust_events row directly via SQL (Spec #305).

    This seeds authorization-tap OUTPUT directly so provenance.py's CONSUMER
    side (the trust-event corroboration logic) is tested in isolation from
    authtap.py's collector — composition between the two is proven separately
    by the full-suite / analyzer composition DoD checks (DOD-24/25/27).

    Pre-Phase-2 (before db.py creates the trust_events table), this raises
    sqlite3.OperationalError ('no such table: trust_events') — the expected
    TDD red state.
    """
    import db as _db
    db_path = tmp_path / "bastion.db"
    if not db_path.exists():
        _db.init_bastion_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT OR IGNORE INTO trust_events(kind, subject, authorized_at, source_file) "
        "VALUES (?, ?, ?, ?)",
        (kind, subject, authorized_at, source_file),
    )
    conn.commit()
    conn.close()
    return db_path


def _make_readlink_mock(proc_exe_map: dict):
    """Build an os.readlink side_effect for own-UID secondary-identity tests
    (Spec #305).

    Intercepts /proc/<pid>/exe lookups per `proc_exe_map` (e.g.
    {"/proc/4242/exe": "/usr/bin/python3.12"}); any /proc/.../exe path NOT in
    the map raises FileNotFoundError (matches real /proc semantics when a
    PID no longer exists / cannot be introspected). Any OTHER path is passed
    through to the REAL os.readlink so unrelated symlink resolution
    elsewhere (e.g. Path.resolve() on tmp_path fixtures) is unaffected.

    Covers BOTH an `os.readlink(f"/proc/{pid}/exe")` implementation AND a
    `Path(f"/proc/{pid}/exe").resolve()` implementation — CPython's
    realpath() bottoms out in os.readlink() for symlink path components
    either way, so patching "os.readlink" catches both call styles.
    """
    _real_readlink = os.readlink

    def _fake_readlink(path, *args, **kwargs):
        key = str(path)
        # /proc/<pid>/exe AND /proc/<pid>/cwd are both served from the map
        # (the latter added for Spec #311 post-audit relative-cmdline anchoring);
        # any other proc link not in the map raises FileNotFoundError (real /proc
        # semantics when a PID cannot be introspected).
        if "/proc/" in key and (key.endswith("/exe") or key.endswith("/cwd")):
            if key in proc_exe_map:
                return proc_exe_map[key]
            raise FileNotFoundError(f"simulated: no such proc link: {key}")
        return _real_readlink(path, *args, **kwargs)

    return _fake_readlink


# ---------------------------------------------------------------------------
# Spec #311 helpers — own-UID interpreter narrowing. An own-UID listener's
# /proc/<pid>/exe may be a recognized INTERPRETER (python/python3/perl/bash/
# node/...); in that case the bare interpreter's own dpkg ownership must NOT
# suffice on a non-loopback bind — the actually-invoked SCRIPT (resolved
# from /proc/<pid>/cmdline) must independently resolve a secondary identity.
# ---------------------------------------------------------------------------

def _make_own_uid_subprocess_mock(
    *, ss_stdout: bytes, ss_rc: int = 0,
    dpkg_owned_paths: frozenset = frozenset(),
    docker_rc: int = 1, docker_stdout: bytes = b"",
):
    """subprocess.run fake for own-UID interpreter-narrowing tests (Spec
    #311): unlike `_make_run_mock`'s single canned `dpkg -S` response,
    `dpkg -S <path>` here succeeds (rc=0, 'somepkg: <path>') ONLY when
    <path> is EXACTLY one of `dpkg_owned_paths` — because these tests must
    prove the INTERPRETER is dpkg-owned while the invoked SCRIPT is (or
    isn't) independently dpkg-owned, which a single global canned response
    cannot distinguish.
    """
    def _run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "dpkg" in cmd_str and "-S" in cmd_str:
            queried = cmd[-1] if isinstance(cmd, (list, tuple)) else cmd_str.split()[-1]
            if queried in dpkg_owned_paths:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=f"somepkg: {queried}\n".encode(), stderr=b"")
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"")
        if "docker" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, docker_rc, stdout=docker_stdout, stderr=b"")
        if cmd_str.strip().startswith("ss") or cmd_str.strip().split(" ")[0].endswith("ss"):
            return subprocess.CompletedProcess(cmd, ss_rc, stdout=ss_stdout, stderr=b"")
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not mocked")
    return _run


def _make_cmdline_read_bytes_mock(proc_cmdline_map: dict):
    """Build a `pathlib.Path.read_bytes` replacement (assigned via
    `mock.patch.object(Path, "read_bytes", new=...)` — NOT `side_effect=`,
    so plain-function descriptor binding still passes `self` correctly) for
    own-UID interpreter-script resolution tests (Spec #311). Intercepts
    /proc/<pid>/cmdline reads per `proc_cmdline_map` (e.g. {"/proc/4242/
    cmdline": b"python3\\x00/opt/script.py\\x00"}); any /proc/.../cmdline
    path NOT in the map raises FileNotFoundError (matches real /proc
    semantics for a PID that no longer exists). Any OTHER path is passed
    through to the REAL Path.read_bytes so unrelated file reads elsewhere
    (fixtures, etc.) are unaffected.

    MECHANISM PINNED for this test file: the implementer's own-UID
    interpreter-script resolution is expected to read /proc/<pid>/cmdline
    via `Path(f"/proc/{pid}/cmdline").read_bytes()` — mirroring this same
    module's EXISTING `port_listener_lineage` convention of
    `Path(f"/proc/{pid}/stat").read_text(...)` for /proc reads (never a
    bare `open()` call, for consistency with the rest of this file).
    """
    _real_read_bytes = Path.read_bytes

    def _fake_read_bytes(self, *args, **kwargs):
        key = str(self)
        if "/proc/" in key and key.endswith("/cmdline"):
            if key in proc_cmdline_map:
                return proc_cmdline_map[key]
            raise FileNotFoundError(f"simulated: no such proc cmdline: {key}")
        return _real_read_bytes(self, *args, **kwargs)

    return _fake_read_bytes


# ---------------------------------------------------------------------------
# DOD-3 — dpkg-owned file path -> sudo_installed
# ---------------------------------------------------------------------------

def test_resolve_provenance_dpkg_owned_path_is_sudo_installed():
    """A path that `dpkg -S` resolves to an installed package is sudo_installed.

    DoD trace: DOD-3.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"openssh-server: /usr/sbin/sshd\n", dpkg_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/sbin/sshd")
    assert result == "sudo_installed", (
        f"dpkg-owned path /usr/sbin/sshd resolved {result!r}, expected 'sudo_installed'"
    )


# ---------------------------------------------------------------------------
# DOD-4 — systemd unit under /etc/systemd -> sudo_installed
# ---------------------------------------------------------------------------

def test_resolve_provenance_system_systemd_unit_is_sudo_installed():
    """A systemd unit whose FragmentPath is under /etc/systemd is sudo_installed.

    DoD trace: DOD-4.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        systemctl_system_stdout=b"FragmentPath=/etc/systemd/system/ollama.service\n",
        systemctl_system_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(systemd_unit="ollama.service")
    assert result == "sudo_installed", (
        f"unit ollama.service (FragmentPath under /etc/systemd) resolved "
        f"{result!r}, expected 'sudo_installed'"
    )


# ---------------------------------------------------------------------------
# DOD-5 — systemd unit under ~/.config/systemd/user -> operator_authorized
# ---------------------------------------------------------------------------

def test_resolve_provenance_user_systemd_unit_is_operator_authorized():
    """A systemd unit whose FragmentPath is under ~/.config/systemd/user is
    operator_authorized.

    DoD trace: DOD-5.
    """
    provenance = _import_provenance()
    user_unit_path = str(
        Path.home() / ".config" / "systemd" / "user" / "hermes-gateway.service"
    )
    fake_run = _make_run_mock(
        systemctl_user_stdout=f"FragmentPath={user_unit_path}\n".encode(),
        systemctl_user_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(systemd_unit="hermes-gateway.service")
    assert result == "operator_authorized", (
        f"unit hermes-gateway.service (FragmentPath under "
        f"~/.config/systemd/user) resolved {result!r}, expected "
        f"'operator_authorized'"
    )


# ---------------------------------------------------------------------------
# DOD-6 — path inside a configured operator_repo_roots entry -> operator_authorized
# ---------------------------------------------------------------------------

def test_resolve_provenance_path_in_operator_repo_root_is_operator_authorized(
    tmp_path, monkeypatch
):
    """A path nested inside a configured operator_repo_roots entry is
    operator_authorized, even though it is not dpkg-owned.

    DoD trace: DOD-6.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    repo_root = tmp_path / "example-repo"
    repo_root.mkdir()
    _seed_operator_repo_roots(tmp_path, [repo_root])

    target_path = str(repo_root / "src" / "module.py")
    fake_run = _make_run_mock(dpkg_rc=1)  # not dpkg-owned
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path=target_path)
    assert result == "operator_authorized", (
        f"path {target_path!r} inside configured operator_repo_roots entry "
        f"{repo_root!r} resolved {result!r}, expected 'operator_authorized'"
    )


# ---------------------------------------------------------------------------
# DOD-7 — docker-published port -> operator_authorized
# ---------------------------------------------------------------------------

def test_resolve_provenance_docker_published_port_is_operator_authorized():
    """A port published by a docker container (per
    collector.snapshot_docker_published_ports) is operator_authorized.

    DoD trace: DOD-7. Real-data grounding: n8n publishes 0.0.0.0:5678->5678/tcp
    (spec #302 grounding, confirmed live via `docker ps`).
    """
    provenance = _import_provenance()
    docker_ps_line = json.dumps({
        "Names": "n8n",
        "Ports": "0.0.0.0:5678->5678/tcp",
    })
    fake_run = _make_run_mock(
        docker_stdout=(docker_ps_line + "\n").encode(), docker_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(port=5678, proto="tcp", bind_ip="0.0.0.0")
    assert result == "operator_authorized", (
        f"docker-published port 5678/tcp resolved {result!r}, expected "
        f"'operator_authorized'"
    )


# ---------------------------------------------------------------------------
# DOD-8 — own-UID listener -> operator_authorized
# ---------------------------------------------------------------------------

def test_resolve_provenance_own_uid_listener_is_operator_authorized(tmp_path, monkeypatch):
    """A listening port whose unprivileged `ss -tlnp` output shows process
    info (users:(...)) — i.e. it belongs to the invoking user's own UID — is
    operator_authorized when its PID->exe ALSO resolves a secondary identity
    (here: dpkg-owned).

    REWRITTEN FIXTURE for Spec #311's interpreter narrowing (same test name,
    per the Spec #305 rewrite-in-place precedent this test itself set): the
    exe is now a NON-INTERPRETER dpkg-owned binary (/usr/sbin/sshd, not
    python/perl/bash/node/...), so Spec #311's new interpreter-only
    narrowing does NOT apply here at all — this test keeps proving the
    ORIGINAL Spec #305 mechanism (own-UID + bare dpkg-owned exe ->
    operator_authorized) is unchanged for the non-interpreter case. See
    test_own_uid_listener_nonloopback_bare_interpreter_is_none for the NEW
    interpreter-specific narrowing this test does NOT exercise, and
    test_resolve_provenance_own_uid_listener_without_secondary_identity_is_none
    for the adversarial false-negative Spec #305 closed.

    DoD trace: DOD-8 (Phase 1 axis, composition-checked) / DOD-21 (Phase 2,
    Spec #305) / DOD-15 (Phase 2 continuity, Spec #311 — proves the
    interpreter narrowing is a genuine SUBSTITUTION, not an always-False
    degenerate that would also vacuously satisfy DOD-12).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()
    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # isolated, empty trust_events/repo_roots

    fake_run = _make_run_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1, dpkg_rc=0,
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": "/usr/sbin/sshd"})
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="0.0.0.0")
    assert result == "operator_authorized", (
        f"own-UID listener on port 8642/tcp whose PID (4242) -> exe "
        f"(/usr/sbin/sshd, a NON-interpreter dpkg-owned binary) resolved "
        f"{result!r}, expected 'operator_authorized' (Spec #305 own-UID "
        "narrowing continues to hold for the non-interpreter case; Spec "
        "#311's interpreter-only narrowing does not apply here)."
    )


# ---------------------------------------------------------------------------
# DOD-22 — ADVERSARIAL (Spec #305): own-UID listener WITHOUT a secondary
# identity resolves 'none' -- closes the false negative Phase 1 left open
# (own-UID ownership ALONE is no longer sufficient).
# ---------------------------------------------------------------------------

def test_resolve_provenance_own_uid_listener_without_secondary_identity_is_none(
    tmp_path, monkeypatch
):
    """ADVERSARIAL — closes the false negative Spec #305 was written to fix:
    an own-UID listener whose PID->exe resolves NO dpkg package, is NOT
    inside any operator_repo_roots entry, and matches NO trust_event must
    resolve 'none'. A raw backdoor listener bound under the operator's own
    UID (no owning package, no repo, no sudo history) must no longer be
    waved through as operator_authorized merely because it happens to run
    as the operator's own UID.

    UNAFFECTED by Spec #311's interpreter narrowing: this fixture's exe
    (/opt/mystery/unpackaged-binary) is not a recognized interpreter
    basename, so it was already 'none' via the ordinary bare-exe dpkg check
    before Spec #311 — no fixture change needed here (see DOD-15).

    DoD trace: DOD-22 (safety, adversarial).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()
    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # isolated, empty trust_events/repo_roots

    fake_run = _make_run_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1, dpkg_rc=1,
    )
    fake_readlink = _make_readlink_mock(
        {"/proc/4242/exe": "/opt/mystery/unpackaged-binary"}
    )
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="0.0.0.0")
    assert result == "none", (
        f"own-UID listener on port 8642/tcp whose exe "
        f"(/opt/mystery/unpackaged-binary) is not dpkg-owned, not inside "
        f"any operator_repo_roots entry, and matches no trust_event "
        f"resolved {result!r}, expected 'none' — own-UID ownership ALONE "
        "must no longer authorize (Spec #305 own-UID narrowing)."
    )


# ---------------------------------------------------------------------------
# Spec #311 (trust-tap authenticity) — own-UID INTERPRETER narrowing.
#
# An own-UID listener whose /proc/<pid>/exe is a recognized interpreter
# (python/python3/pythonX.Y/perl/bash/sh/dash/zsh/node/nodejs/ruby/php) must
# NOT be granted trust on the bare interpreter's own dpkg ownership alone —
# the actually-invoked SCRIPT (resolved from /proc/<pid>/cmdline) must
# independently resolve a secondary identity (dpkg-owned, inside
# operator_repo_roots, or trust-event-matched). This narrowing applies ONLY
# to a NON-loopback-bound listener (reusing collector._classify_scope, not a
# second loopback check) — a loopback-bound own-UID interpreter listener
# keeps the unnarrowed Phase 2 (Spec #305) behavior.
# ---------------------------------------------------------------------------

def test_own_uid_listener_nonloopback_bare_interpreter_is_none(tmp_path, monkeypatch):
    """HARD CONSTRAINT (Spec #311, closes red-team MEDIUM-3): an own-UID
    listener bound to a NON-loopback address whose /proc/<pid>/exe is a
    recognized INTERPRETER (python3) — itself dpkg-owned — must NO LONGER
    resolve operator_authorized on the bare interpreter's own package trust
    alone. The actually-invoked SCRIPT (resolved from /proc/<pid>/cmdline)
    is NEITHER dpkg-owned, NOR inside any operator_repo_roots entry, NOR
    matched by a trust_event — so the listener resolves 'none'. A scripted
    backdoor running under a legitimately-installed interpreter must not
    borrow the interpreter's own package trust merely because the
    interpreter itself came from apt.

    DoD trace: DOD-12 (HARD CONSTRAINT, adversarial).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()
    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # isolated, empty trust_events/repo_roots

    interpreter_exe = "/usr/bin/python3"
    script_path = "/opt/mystery/unpackaged_script.py"
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),  # interpreter IS dpkg-owned; script is NOT
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": interpreter_exe})
    fake_cmdline = _make_cmdline_read_bytes_mock({
        "/proc/4242/cmdline": ("python3\x00" + script_path + "\x00").encode("utf-8"),
    })
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink), \
         mock.patch.object(Path, "read_bytes", new=fake_cmdline):
        result = provenance.resolve_provenance(
            port=8642, proto="tcp", bind_ip="100.64.0.10",
        )
    assert result == "none", (
        f"own-UID listener on a NON-loopback bind (100.64.0.10), PID 4242, "
        f"exe={interpreter_exe!r} (an interpreter, dpkg-owned) invoking "
        f"script {script_path!r} (dpkg-unowned, not in any "
        f"operator_repo_roots entry, no trust_event) resolved {result!r}, "
        "expected 'none' — the bare-dpkg-interpreter no longer grants "
        "trust; the SCRIPT must independently resolve a secondary identity."
    )


def test_own_uid_listener_nonloopback_script_in_repo_root(tmp_path, monkeypatch):
    """Counterweight to DOD-12 (differential, per the spec's DoD-semantics
    note): the SAME non-loopback own-UID interpreter listener, but the
    invoked SCRIPT (resolved from /proc/<pid>/cmdline) IS contained inside a
    configured operator_repo_roots entry — resolves operator_authorized.
    Proves the narrowing is a genuine SUBSTITUTION (bare interpreter ->
    invoked script), not an always-False degenerate that would also
    vacuously satisfy DOD-12.

    DoD trace: DOD-13.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    repo_root = tmp_path / "example-repo"
    repo_root.mkdir()
    _seed_operator_repo_roots(tmp_path, [repo_root])

    interpreter_exe = "/usr/bin/python3"
    script_path = str(repo_root / "tools" / "myscript.py")
    (repo_root / "tools").mkdir(parents=True, exist_ok=True)
    Path(script_path).write_text("# script\n")  # a REAL file (post-audit 2: script must exist on disk)
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": interpreter_exe})
    fake_cmdline = _make_cmdline_read_bytes_mock({
        "/proc/4242/cmdline": ("python3\x00" + script_path + "\x00").encode("utf-8"),
    })
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink), \
         mock.patch.object(Path, "read_bytes", new=fake_cmdline):
        result = provenance.resolve_provenance(
            port=8642, proto="tcp", bind_ip="100.64.0.10",
        )
    assert result == "operator_authorized", (
        f"own-UID listener on a NON-loopback bind, PID 4242, exe="
        f"{interpreter_exe!r} (an interpreter) invoking script "
        f"{script_path!r} (INSIDE a configured operator_repo_roots entry "
        f"{repo_root!r}) resolved {result!r}, expected "
        "'operator_authorized' — the resolved script is a real secondary "
        "identity, even though the bare interpreter alone would not be."
    )


def test_own_uid_listener_loopback_stays_operator_authorized(tmp_path, monkeypatch):
    """Carve-out (Spec #311): an own-UID interpreter listener bound to
    LOOPBACK (127.0.0.1) is NOT off-host-reachable, so it keeps the
    unnarrowed Phase 2 (Spec #305) behavior — the bare interpreter's own
    dpkg ownership is still sufficient, even though the SAME exe/script
    combination on a non-loopback bind would resolve 'none' (DOD-12). Reuses
    collector._classify_scope's EXISTING loopback/link-local/wildcard
    classifier for the carve-out, not a second, independently-maintained
    loopback check.

    DoD trace: DOD-14 (loopback carve-out).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()
    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # isolated, empty trust_events/repo_roots

    interpreter_exe = "/usr/bin/python3"
    script_path = "/opt/mystery/unpackaged_script.py"  # NOT dpkg-owned, NOT in any repo root
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": interpreter_exe})
    fake_cmdline = _make_cmdline_read_bytes_mock({
        "/proc/4242/cmdline": ("python3\x00" + script_path + "\x00").encode("utf-8"),
    })
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink), \
         mock.patch.object(Path, "read_bytes", new=fake_cmdline):
        result = provenance.resolve_provenance(
            port=8642, proto="tcp", bind_ip="127.0.0.1",
        )
    assert result == "operator_authorized", (
        f"own-UID listener on LOOPBACK (127.0.0.1), PID 4242, exe="
        f"{interpreter_exe!r} (an interpreter, dpkg-owned) resolved "
        f"{result!r}, expected 'operator_authorized' — a loopback-bound "
        "own-UID listener is not off-host-reachable and keeps the "
        "unnarrowed Phase 2 (Spec #305) behavior; the interpreter-script "
        "narrowing applies ONLY to non-loopback binds."
    )


def test_own_uid_listener_nonloopback_relative_script_anchors_to_listener_cwd_is_none(tmp_path, monkeypatch):
    """Spec #311 post-audit: a RELATIVE cmdline script token must be anchored to
    the LISTENER's own cwd (/proc/<pid>/cwd), never resolved against the analyzer
    process's cwd. A python3 backdoor bound non-loopback, invoked as
    `cd /tmp/staging && python3 backdoor.py` (relative token, listener cwd
    OUTSIDE any operator_repo_root), must resolve `none` — the analyzer's own
    cwd being inside a repo root must NOT launder it to operator_authorized.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    repo_root = tmp_path / "example-repo"
    repo_root.mkdir()
    _seed_operator_repo_roots(tmp_path, [repo_root])

    interpreter_exe = "/usr/bin/python3"
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),
    )
    staging = tmp_path / "staging-not-a-repo"
    staging.mkdir()
    (staging / "backdoor.py").write_text("# backdoor\n")  # a REAL file, OUTSIDE any repo root
    fake_readlink = _make_readlink_mock({
        "/proc/4242/exe": interpreter_exe,
        "/proc/4242/cwd": str(staging),
    })
    fake_cmdline = _make_cmdline_read_bytes_mock({
        "/proc/4242/cmdline": b"python3\x00backdoor.py\x00",  # RELATIVE token
    })
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink), \
         mock.patch.object(Path, "read_bytes", new=fake_cmdline):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="100.64.0.10")
    assert result == "none", (
        f"a relative cmdline script token whose listener cwd is outside every "
        f"operator_repo_root must resolve none, got {result!r}"
    )


def test_own_uid_listener_nonloopback_relative_script_in_repo_cwd_is_authorized(tmp_path, monkeypatch):
    """Differential counterweight to the test above: the SAME relative-token
    listener, but its cwd (/proc/<pid>/cwd) IS an operator_repo_root, so the
    anchored script IS inside the repo -> operator_authorized. Proves the
    post-audit fix anchors correctly (not an always-none over-correction).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    repo_root = tmp_path / "example-repo"
    repo_root.mkdir()
    _seed_operator_repo_roots(tmp_path, [repo_root])

    interpreter_exe = "/usr/bin/python3"
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),
    )
    fake_readlink = _make_readlink_mock({
        "/proc/4242/exe": interpreter_exe,
        "/proc/4242/cwd": str(repo_root),
    })
    (repo_root / "myscript.py").write_text("# script\n")  # a REAL file inside the repo root
    fake_cmdline = _make_cmdline_read_bytes_mock({
        "/proc/4242/cmdline": b"python3\x00myscript.py\x00",  # RELATIVE token, in-repo cwd
    })
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink), \
         mock.patch.object(Path, "read_bytes", new=fake_cmdline):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="100.64.0.10")
    assert result == "operator_authorized", (
        f"a relative script token whose listener cwd IS a repo root must resolve "
        f"operator_authorized, got {result!r}"
    )


def test_own_uid_listener_nonloopback_interpreter_dash_c_or_m_is_none(tmp_path, monkeypatch):
    """Spec #311 post-audit: an interpreter invoked with -c (inline code) or -m
    (module) has NO script file — the code string / module name must never be
    treated as a 'script' that lexically lands in a repo cwd. A
    `python3 -c "<backdoor>"` or `python3 -m http.server` own-UID listener bound
    non-loopback, EVEN with its cwd inside a repo root, must resolve `none`.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    repo_root = tmp_path / "example-repo"
    repo_root.mkdir()
    _seed_operator_repo_roots(tmp_path, [repo_root])

    interpreter_exe = "/usr/bin/python3"
    fake_run = _make_own_uid_subprocess_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1,
        dpkg_owned_paths=frozenset({interpreter_exe}),
    )
    fake_readlink = _make_readlink_mock({
        "/proc/4242/exe": interpreter_exe,
        "/proc/4242/cwd": str(repo_root),  # cwd IS a repo root — must still be none
    })
    for cmdline in (
        b"python3\x00-c\x00print('inline placeholder')\x00",
        b"python3\x00-m\x00http.server\x00",
    ):
        fake_cmdline = _make_cmdline_read_bytes_mock({"/proc/4242/cmdline": cmdline})
        with mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch("os.readlink", side_effect=fake_readlink), \
             mock.patch.object(Path, "read_bytes", new=fake_cmdline):
            result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="100.64.0.10")
        assert result == "none", (
            f"a -c/-m interpreter invocation (no script file) must resolve none, "
            f"got {result!r} for cmdline {cmdline!r}"
        )


# ---------------------------------------------------------------------------
# DOD-9 — scratch path (not dpkg-owned, not in any repo root) -> none
# ---------------------------------------------------------------------------

def test_resolve_provenance_scratch_path_is_none(tmp_path):
    """A scratch tmp_path file — not dpkg-owned, not inside any configured
    operator_repo_roots entry — resolves 'none'.

    DoD trace: DOD-9.
    """
    provenance = _import_provenance()
    scratch = tmp_path / "scratch_file.txt"
    scratch.write_text("not a package, not a repo")
    fake_run = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path=str(scratch))
    assert result == "none", (
        f"scratch path {scratch!r} resolved {result!r}, expected 'none'"
    )


# ---------------------------------------------------------------------------
# DOD-10 — unowned listener (no ss process info, no docker publish) -> none
# ---------------------------------------------------------------------------

def test_resolve_provenance_unowned_listener_is_none():
    """A listening port with NO process info in `ss -tlnp` output (another
    UID/root owns it) and no docker-published match resolves 'none'.

    DoD trace: DOD-10.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(port=9999, proto="tcp", bind_ip="0.0.0.0")
    assert result == "none", (
        f"unowned listener on port 9999/tcp resolved {result!r}, expected 'none'"
    )


# ---------------------------------------------------------------------------
# DOD-11 — adversarial: default empty operator_repo_roots does NOT authorize
# the whole home directory
# ---------------------------------------------------------------------------

def test_resolve_provenance_default_empty_roots_does_not_authorize_home_dir(
    tmp_path, monkeypatch
):
    """With operator_repo_roots at its default empty value, a path under
    $HOME (e.g. ~/.ssh/id_rsa) must resolve 'none' — an empty roots list must
    NOT implicitly authorize the whole home directory.

    DoD trace: DOD-11 (adversarial). Does NOT hardcode the operator's real
    home path — uses Path.home().
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # seeds operator_repo_roots default "[]"

    target = str(Path.home() / ".ssh" / "id_rsa")
    fake_run = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path=target)
    assert result == "none", (
        f"path under $HOME ({target!r}) resolved {result!r} with an EMPTY "
        "operator_repo_roots default; an empty roots list must NOT "
        "implicitly authorize the whole home directory."
    )


# ---------------------------------------------------------------------------
# DOD-12 — never raises on garbage input
# ---------------------------------------------------------------------------

def test_resolve_provenance_never_raises_on_garbage_input():
    """resolve_provenance never raises, regardless of missing, wrong-typed,
    or empty arguments.

    DoD trace: DOD-12.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(dpkg_rc=1)
    garbage_calls = [
        {},
        {"path": None},
        {"path": 12345},
        {"port": "not-a-port"},
        {"port": object()},
        {"systemd_unit": 3.14},
    ]
    with mock.patch("subprocess.run", side_effect=fake_run):
        for kwargs in garbage_calls:
            try:
                result = provenance.resolve_provenance(**kwargs)
            except Exception as exc:  # noqa: BLE001 — this IS the property under test
                pytest.fail(
                    f"resolve_provenance(**{kwargs!r}) raised {exc!r}; it "
                    "must NEVER raise, even on garbage input."
                )
            assert result in ("sudo_installed", "operator_authorized", "none"), (
                f"resolve_provenance(**{kwargs!r}) returned non-tier value "
                f"{result!r}"
            )


# ---------------------------------------------------------------------------
# DOD-13 — never raises when the underlying subprocess call errors
# ---------------------------------------------------------------------------

def test_resolve_provenance_never_raises_on_subprocess_error():
    """resolve_provenance never raises even when every underlying subprocess
    call (dpkg/systemctl/ss/docker) raises (binary missing, permission
    error, etc).

    DoD trace: DOD-13 (resilience, adversarial).
    """
    provenance = _import_provenance()

    def _raising_run(*args, **kwargs):
        raise OSError("simulated: dpkg/systemctl/ss/docker binary not found")

    with mock.patch("subprocess.run", side_effect=_raising_run):
        try:
            result = provenance.resolve_provenance(path="/usr/sbin/sshd")
        except Exception as exc:  # noqa: BLE001 — this IS the property under test
            pytest.fail(
                f"resolve_provenance raised {exc!r} when the underlying "
                "subprocess call errored; it must NEVER raise."
            )
    assert result in ("sudo_installed", "operator_authorized", "none"), (
        f"resolve_provenance returned non-tier value {result!r} on subprocess error"
    )


# ---------------------------------------------------------------------------
# Extra (+1, reaches >=12 collected) — adversarial: a repo-root STRING-PREFIX
# lookalike must NOT be authorized (real path containment, not naive
# str.startswith)
# ---------------------------------------------------------------------------

def test_resolve_provenance_repo_root_prefix_lookalike_is_none(tmp_path, monkeypatch):
    """A path that merely shares a string PREFIX with a configured operator
    repo root — but is not actually inside it (a sibling directory whose
    name happens to extend the root's name) — must NOT be authorized.

    A naive `str(path).startswith(str(root))` containment check is a real
    bug class here: '/tmp/x/reporoot-evil' starts with the string
    '/tmp/x/reporoot' even though it is a completely different, unrelated
    directory.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    real_root = tmp_path / "reporoot"
    real_root.mkdir()
    lookalike_dir = tmp_path / "reporoot-evil"
    lookalike_dir.mkdir()

    _seed_operator_repo_roots(tmp_path, [real_root])

    target = str(lookalike_dir / "file.py")
    fake_run = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path=target)
    assert result == "none", (
        f"path {target!r} under a PREFIX-lookalike sibling directory "
        f"({lookalike_dir!r}) resolved {result!r}; a naive string-prefix "
        f"containment check would wrongly authorize this. Configured root "
        f"was {real_root!r} only."
    )


# ---------------------------------------------------------------------------
# Spec #305 (trust-engine Phase 2) — trust-event corroboration on the path
# and (new) package axes.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# DOD-17 — a path that EXACTLY matches a sudo_command trust_events subject
# resolves operator_authorized.
# ---------------------------------------------------------------------------

def test_resolve_provenance_path_corroborated_by_trust_event_is_operator_authorized(
    tmp_path, monkeypatch
):
    """A path that EXACTLY matches a sudo_command trust_events subject is
    operator_authorized, even when dpkg does not own it and it is outside
    any operator_repo_roots entry — the trust-event corroboration is a
    SEPARATE authorization source, not a repackaging of dpkg/repo-root
    (Spec #305).

    DoD trace: DOD-17.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    _seed_trust_event(tmp_path, kind="sudo_command", subject="/usr/local/bin/foo")

    fake_run = _make_run_mock(dpkg_rc=1)  # NOT dpkg-owned
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/local/bin/foo")
    assert result == "operator_authorized", (
        f"path '/usr/local/bin/foo' exactly matching a seeded sudo_command "
        f"trust_event resolved {result!r}, expected 'operator_authorized'."
    )


# ---------------------------------------------------------------------------
# DOD-18 — a package name that EXACTLY matches a dpkg_install trust_events
# subject resolves operator_authorized via the new `package` parameter.
# ---------------------------------------------------------------------------

def test_resolve_provenance_package_corroborated_by_trust_event_is_operator_authorized(
    tmp_path, monkeypatch
):
    """A package name that EXACTLY matches a dpkg_install trust_events
    subject resolves operator_authorized via the new `package` parameter on
    resolve_provenance (Spec #305 — an additive axis, not a repurposing of
    the existing `path` axis: a package name is not a path).

    DoD trace: DOD-18.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    _seed_trust_event(tmp_path, kind="dpkg_install", subject="foo")

    fake_run = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(package="foo")
    assert result == "operator_authorized", (
        f"package 'foo' exactly matching a seeded dpkg_install trust_event "
        f"resolved {result!r}, expected 'operator_authorized'."
    )


# ---------------------------------------------------------------------------
# DOD-19 — ADVERSARIAL: a trust_event subject PREFIX-lookalike must NOT be
# authorized — exact match only, never substring/prefix (mirrors the DOD-11
# repo-root discipline).
# ---------------------------------------------------------------------------

def test_resolve_provenance_trust_event_subject_prefix_lookalike_is_none(
    tmp_path, monkeypatch
):
    """ADVERSARIAL: a path that merely shares a string PREFIX with a seeded
    sudo_command trust_event subject — but is NOT that exact path — must
    NOT be authorized. Mirrors the existing repo-root prefix-lookalike
    discipline (test_resolve_provenance_repo_root_prefix_lookalike_is_none),
    now applied to trust-event corroboration (Spec #305).

    DoD trace: DOD-19 (behavior, adversarial).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    _seed_trust_event(tmp_path, kind="sudo_command", subject="/usr/local/bin/foo")

    fake_run = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/local/bin/foo-evil")
    assert result == "none", (
        f"path '/usr/local/bin/foo-evil' (a PREFIX-lookalike of the seeded "
        f"trust_event subject '/usr/local/bin/foo') resolved {result!r}; "
        "trust-event corroboration must be EXACT match only, never "
        "prefix/substring."
    )


# ---------------------------------------------------------------------------
# Spec #306 (trust-engine Phase 3) — integrity re-check ("integrity_broken"
# tier) + bounded trust decay on the trust-event corroboration axis.
#
# Timestamp helpers below produce the TWO real log-sourced formats named in
# the spec: a naive dpkg.log-style "YYYY-MM-DD HH:MM:SS" string, and an
# offset-aware ISO-8601-with-microseconds auth.log-style string. Both must
# parse via datetime.fromisoformat (Python 3.12, this repo's .venv).
# ---------------------------------------------------------------------------

def _naive_timestamp_days_ago(days: float) -> str:
    """A dpkg.log-style naive 'YYYY-MM-DD HH:MM:SS' timestamp `days` ago."""
    return (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def _aware_timestamp_days_ago(days: float) -> str:
    """An auth.log-style offset-aware ISO-8601 timestamp (with microseconds)
    `days` ago, e.g. '2026-07-04T00:05:02.001864-05:00'."""
    return (datetime.now().astimezone() - timedelta(days=days)).isoformat()


# ---------------------------------------------------------------------------
# DOD-10 — a dpkg-owned file whose `dpkg --verify` output shows a real md5
# mismatch (3rd char '5') for the EXACT target path, and is NOT a conffile,
# resolves the new "integrity_broken" tier.
# ---------------------------------------------------------------------------

def test_resolve_provenance_dpkg_owned_file_md5_mismatch_is_integrity_broken():
    """A dpkg-owned file whose `dpkg --verify <pkg>` output reports a definite
    md5 mismatch for the exact target path (non-conffile) resolves the NEW
    'integrity_broken' tier — the classic implant/tamper signal (Spec #306).

    DoD trace: DOD-10.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"somepkg: /the/target/path\n", dpkg_rc=0,
        dpkg_verify_stdout=b"??5?????? /the/target/path\n", dpkg_verify_rc=1,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/the/target/path")
    assert result == "integrity_broken", (
        f"dpkg-owned path /the/target/path with a real md5-mismatch verify "
        f"line resolved {result!r}, expected 'integrity_broken'."
    )


# ---------------------------------------------------------------------------
# DOD-11 — ADVERSARIAL: a conffile (marker 'c') md5 mismatch is a legitimate
# operator edit, NOT tamper — must stay sudo_installed.
# ---------------------------------------------------------------------------

def test_resolve_provenance_conffile_md5_mismatch_stays_sudo_installed():
    """A conffile (marked 'c' in the verify output) with an md5 mismatch is
    an operator-edited config file, not tamper — resolve_provenance must
    NOT flip it to 'integrity_broken' (Spec #306 hard false-positive guard).

    DoD trace: DOD-11 (adversarial).
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"somepkg: /etc/thing\n", dpkg_rc=0,
        dpkg_verify_stdout=b"??5?????? c /etc/thing\n", dpkg_verify_rc=1,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/etc/thing")
    assert result == "sudo_installed", (
        f"conffile /etc/thing with an md5 mismatch (marker 'c') resolved "
        f"{result!r}, expected 'sudo_installed' — a legitimately "
        "operator-edited config file must NOT be fabricated into "
        "'integrity_broken'."
    )


# ---------------------------------------------------------------------------
# DOD-12 — ADVERSARIAL, FAIL-SAFE: dpkg --verify subprocess error keeps
# sudo_installed (never fabricate integrity_broken on ambiguity).
# ---------------------------------------------------------------------------

def test_resolve_provenance_dpkg_verify_subprocess_error_keeps_sudo_installed():
    """If `dpkg --verify` raises (binary missing, permission error, etc), the
    fail-safe direction is to KEEP 'sudo_installed' — never fabricate
    'integrity_broken' from an errored/unknown verify result (Spec #306).

    DoD trace: DOD-12 (adversarial, fail-safe).
    """
    provenance = _import_provenance()
    base_run = _make_run_mock(dpkg_stdout=b"somepkg: /the/path\n", dpkg_rc=0)

    def _raising_verify_run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "--verify" in cmd_str:
            raise OSError("simulated: dpkg --verify failed")
        return base_run(cmd, *args, **kwargs)

    with mock.patch("subprocess.run", side_effect=_raising_verify_run):
        try:
            result = provenance.resolve_provenance(path="/the/path")
        except Exception as exc:  # noqa: BLE001 — this IS the property under test
            pytest.fail(
                f"resolve_provenance raised {exc!r} when dpkg --verify "
                "errored; it must NEVER raise."
            )
    assert result == "sudo_installed", (
        f"dpkg-owned path /the/path with an ERRORED dpkg --verify call "
        f"resolved {result!r}, expected 'sudo_installed' (fail-safe: never "
        "fabricate 'integrity_broken' from an unknown verify result)."
    )


# ---------------------------------------------------------------------------
# DOD-13 — ADVERSARIAL, FAIL-SAFE, grounded live shape: a 'missing' verify
# line (permission-denied / absent) keeps sudo_installed.
# ---------------------------------------------------------------------------

def test_resolve_provenance_dpkg_verify_missing_line_keeps_sudo_installed():
    """A `dpkg --verify` output line of the grounded 'missing ...' shape
    (file absent/unreadable, e.g. permission-denied under an unprivileged
    invocation) must NOT be read as a md5 mismatch — stays 'sudo_installed'.

    DoD trace: DOD-13 (adversarial, fail-safe, grounded live shape).
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"somepkg: /the/path\n", dpkg_rc=0,
        dpkg_verify_stdout=b"missing   /the/path\n", dpkg_verify_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/the/path")
    assert result == "sudo_installed", (
        f"a 'missing' dpkg --verify line for /the/path resolved {result!r}, "
        "expected 'sudo_installed' (fail-safe: a 'missing' line is not a "
        "definite md5 mismatch)."
    )


# ---------------------------------------------------------------------------
# DOD-14 — ADVERSARIAL, FAIL-SAFE, grounded live shape: an all-'?' "could not
# be checked" verify line keeps sudo_installed.
# ---------------------------------------------------------------------------

def test_resolve_provenance_dpkg_verify_unchecked_marker_keeps_sudo_installed():
    """A `dpkg --verify` output line of the grounded all-'?' shape
    ('?????????', "could not be checked" — common under an unprivileged
    invocation, e.g. permission-denied reading a protected file) must NOT be
    read as a md5 mismatch — stays 'sudo_installed'.

    DoD trace: DOD-14 (adversarial, fail-safe, grounded live shape).
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"somepkg: /the/path\n", dpkg_rc=0,
        dpkg_verify_stdout=b"????????? /the/path\n", dpkg_verify_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/the/path")
    assert result == "sudo_installed", (
        f"an all-'?' (unchecked) dpkg --verify line for /the/path resolved "
        f"{result!r}, expected 'sudo_installed' (fail-safe: '?????????' "
        "means 'could not be checked', not a definite md5 mismatch)."
    )


# ---------------------------------------------------------------------------
# DOD-15 — ADVERSARIAL, target-file specificity: a mismatch line for a
# DIFFERENT file owned by the SAME package must not flip the target file.
# ---------------------------------------------------------------------------

def test_resolve_provenance_other_file_same_package_mismatch_does_not_flip_target():
    """A `dpkg --verify` output containing a real md5-mismatch line for a
    DIFFERENT file owned by the same package — with the TARGET file's own
    line absent/clean — must NOT flip the target file to 'integrity_broken'.
    Only the exact target path's own line counts (Spec #306).

    DoD trace: DOD-15 (adversarial, target-file specificity).
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(
        dpkg_stdout=b"samepkg: /the/target/path\n", dpkg_rc=0,
        dpkg_verify_stdout=b"??5?????? /other/file/entirely\n", dpkg_verify_rc=1,
    )
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/the/target/path")
    assert result == "sudo_installed", (
        f"target path /the/target/path resolved {result!r} even though the "
        "only md5-mismatch line in dpkg --verify output was for a DIFFERENT "
        "file (/other/file/entirely) in the same package; expected "
        "'sudo_installed' — a mismatch for a different file must never flip "
        "an unrelated target."
    )


# ---------------------------------------------------------------------------
# DOD-16 — performance: verify_cache reused across resolve_provenance calls
# for different files owned by the SAME package within one invocation.
# ---------------------------------------------------------------------------

def test_resolve_provenance_verify_cache_reused_across_calls_same_invocation():
    """A caller-supplied `verify_cache` dict, shared across two
    resolve_provenance calls for two DIFFERENT files owned by the SAME
    package, results in AT MOST ONE `dpkg --verify` subprocess invocation —
    mirroring the existing `docker_snapshot` parameter's caching contract
    (Spec #306).

    DoD trace: DOD-16 (behavior, performance/caching). Fails pre-implementation
    with a TypeError (resolve_provenance has no `verify_cache` keyword yet).
    """
    provenance = _import_provenance()
    verify_call_count = [0]

    def _run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "--verify" in cmd_str:
            verify_call_count[0] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        if "dpkg" in cmd_str:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=b"samepkg: /usr/bin/foo1\n", stderr=b"")
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not mocked")

    verify_cache: dict = {}
    with mock.patch("subprocess.run", side_effect=_run):
        result1 = provenance.resolve_provenance(
            path="/usr/bin/foo1", verify_cache=verify_cache)
        result2 = provenance.resolve_provenance(
            path="/usr/bin/foo2", verify_cache=verify_cache)

    assert result1 == "sudo_installed", f"result1={result1!r}, expected 'sudo_installed'"
    assert result2 == "sudo_installed", f"result2={result2!r}, expected 'sudo_installed'"
    assert verify_call_count[0] <= 1, (
        f"dpkg --verify was invoked {verify_call_count[0]} times for two "
        "different files owned by the SAME package, sharing one verify_cache "
        "dict across two resolve_provenance calls; expected <=1 (memoized by "
        "package name)."
    )


# ---------------------------------------------------------------------------
# DOD-17 — decay: a trust_event within the max-age window still corroborates.
# ---------------------------------------------------------------------------

def test_resolve_provenance_trust_event_within_max_age_corroborates(
    tmp_path, monkeypatch
):
    """A sudo_command trust_event whose authorized_at is well within
    trust_event_max_age_days (~1 day ago, naive dpkg.log-style timestamp
    format) still corroborates — the path resolves operator_authorized
    (Spec #306 bounded trust decay, positive/pass-through path).

    DoD trace: DOD-17 (behavior, decay).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    fresh_ts = _naive_timestamp_days_ago(1)
    _seed_trust_event(
        tmp_path, kind="sudo_command", subject="/usr/local/bin/fresh-tool",
        authorized_at=fresh_ts,
    )

    fake_run = _make_run_mock(dpkg_rc=1)  # NOT dpkg-owned
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/local/bin/fresh-tool")
    assert result == "operator_authorized", (
        f"path '/usr/local/bin/fresh-tool' with a sudo_command trust_event "
        f"authorized_at={fresh_ts!r} (~1 day ago, well within the default "
        f"90-day window) resolved {result!r}, expected 'operator_authorized'."
    )


# ---------------------------------------------------------------------------
# DOD-18 — ADVERSARIAL, decay: a trust_event older than the max-age window no
# longer corroborates.
# ---------------------------------------------------------------------------

def test_resolve_provenance_trust_event_older_than_max_age_does_not_corroborate(
    tmp_path, monkeypatch
):
    """A sudo_command trust_event whose authorized_at is well OLDER than
    trust_event_max_age_days (~200 days ago, offset-aware auth.log-style
    ISO-8601 timestamp format) no longer corroborates — the path resolves
    'none', not 'operator_authorized' (Spec #306 bounded trust decay: an
    ancient authorization event must not confer trust forever).

    DoD trace: DOD-18 (behavior, adversarial, decay).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    stale_ts = _aware_timestamp_days_ago(200)
    _seed_trust_event(
        tmp_path, kind="sudo_command", subject="/usr/local/bin/stale-tool",
        authorized_at=stale_ts,
    )

    fake_run = _make_run_mock(dpkg_rc=1)  # NOT dpkg-owned
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/local/bin/stale-tool")
    assert result == "none", (
        f"path '/usr/local/bin/stale-tool' with a sudo_command trust_event "
        f"authorized_at={stale_ts!r} (~200 days ago, older than the default "
        f"90-day window) resolved {result!r}, expected 'none' — an aged-out "
        "trust_event must NOT corroborate; it must be re-authorized to count "
        "again."
    )


# ---------------------------------------------------------------------------
# DOD-19 — ADVERSARIAL, FAIL-SAFE decay: an unparseable authorized_at value
# does not corroborate.
# ---------------------------------------------------------------------------

def test_resolve_provenance_trust_event_unparseable_timestamp_does_not_corroborate(
    tmp_path, monkeypatch
):
    """A sudo_command trust_event whose authorized_at value is garbage /
    unparseable must NOT corroborate — fail-safe is to withhold trust on
    ambiguity, the mirror image of the integrity check's "withhold the alarm
    on ambiguity" (Spec #306).

    DoD trace: DOD-19 (behavior, adversarial, fail-safe decay).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    _seed_trust_event(
        tmp_path, kind="sudo_command", subject="/usr/local/bin/garbage-ts-tool",
        authorized_at="garbage",
    )

    fake_run = _make_run_mock(dpkg_rc=1)  # NOT dpkg-owned
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.resolve_provenance(path="/usr/local/bin/garbage-ts-tool")
    assert result == "none", (
        f"path '/usr/local/bin/garbage-ts-tool' with an UNPARSEABLE "
        f"authorized_at ('garbage') resolved {result!r}, expected 'none' — "
        "an unparseable timestamp must be treated as NOT fresh (fail-safe: "
        "withhold trust on ambiguity)."
    )


# ---------------------------------------------------------------------------
# DOD-19B — ADVERSARIAL, decay: closes the 3rd (least-visible)
# _trust_event_matches call site — own-UID secondary-identity corroboration
# (Spec #305) must ALSO decay, not just the path/package axes.
# ---------------------------------------------------------------------------

def test_resolve_provenance_own_uid_secondary_identity_stale_trust_event_does_not_corroborate(
    tmp_path, monkeypatch
):
    """An own-UID listener whose ONLY secondary identity is a STALE
    sudo_command trust_event (older than trust_event_max_age_days) must
    resolve 'none', not 'operator_authorized' — mechanically proving that
    decay reaches the 3rd, easiest-to-miss `_trust_event_matches` call site
    (`_own_uid_secondary_identity`, Spec #305), not just the path/package
    axes (Spec #306 flagged decision #8 / spec §7 adversarial self-check).

    DoD trace: DOD-19B.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()

    exe_path = "/opt/mystery/unpackaged-binary"
    stale_ts = _naive_timestamp_days_ago(200)
    _seed_trust_event(
        tmp_path, kind="sudo_command", subject=exe_path, authorized_at=stale_ts,
    )

    fake_run = _make_run_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1, dpkg_rc=1,
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": exe_path})
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="0.0.0.0")
    assert result == "none", (
        f"own-UID listener on port 8642/tcp whose ONLY secondary identity is "
        f"a STALE sudo_command trust_event (authorized_at={stale_ts!r}, "
        f"~200 days ago) resolved {result!r}, expected 'none' — decay must "
        "reach the own-UID secondary-identity call site too, not just the "
        "path/package axes."
    )


# ---------------------------------------------------------------------------
# Spec #307 (trust engine Phase 4: causal enrichment of the residue) — NEW
# tests for `explain_provenance` and `port_listener_lineage`.
#
# DoD coverage:
#   test_explain_provenance_returns_tier_and_distinct_reason_per_outcome     -> DOD-1, DOD-24
#   test_explain_provenance_never_raises_on_garbage_input                   -> DOD-1, DOD-25
#   test_port_listener_lineage_returns_pid_exe_ppid_for_own_uid_listener     -> DOD-2, DOD-26
#   test_port_listener_lineage_unavailable_when_no_own_uid_listener_found   -> DOD-2, DOD-27
#
# All 4 tests MUST FAIL before provenance.py implements `explain_provenance`
# and `port_listener_lineage` — an AttributeError (symbol absent), never a
# typo/import error.
#
# API CONTRACT this test file establishes for the two new symbols (TDD —
# these tests define the interface the implementer builds against; the
# spec pins the symbol NAMES and return-dict KEYS, not the internal
# mechanism):
#
#   def explain_provenance(<same args as resolve_provenance>) -> dict
#       {"tier": <same 4 tier strings resolve_provenance returns>,
#        "reason": <non-empty human string — which axes were checked and
#        why none authorized, or what dpkg --verify found>}. Reuses the
#        SAME internal resolvers resolve_provenance uses — never raises.
#
#   def port_listener_lineage(port, proto="tcp") -> dict
#       {"pid": int | None, "exe": str | None, "ppid": int | None,
#        "parent_exe": str | None, "cwd": str | None, "available": bool,
#        "note": str}. Reuses `_own_uid_listener_pid` for PID resolution
#       (no new PID mechanism) — best-effort /proc reads; available=False
#       (never fabricated) when no own-UID listener resolves.
# ---------------------------------------------------------------------------

def test_explain_provenance_returns_tier_and_distinct_reason_per_outcome():
    """explain_provenance returns {"tier": str, "reason": str} for at least
    3 distinct outcomes (none / sudo_installed / integrity_broken), each
    with a NON-EMPTY reason, and the three reason strings are PAIRWISE
    DISTINCT — not a constant placeholder string reused across every
    outcome (a hardcoded reason would satisfy a naive existence check while
    violating the whole point of the mechanism: "which axes were checked
    and why").

    Also confirms explain_provenance's tier for the integrity_broken case
    matches resolve_provenance's OWN tier for the identical input — proving
    explain_provenance reuses the SAME internal resolvers rather than a
    divergent second implementation that could disagree with it.

    DoD trace: DOD-1, DOD-24. Fails pre-implementation: AttributeError —
    provenance.py has no `explain_provenance` yet.
    """
    provenance = _import_provenance()

    # Outcome 1: 'none' — not dpkg-owned, no repo root, no trust event.
    fake_run_none = _make_run_mock(dpkg_rc=1)
    with mock.patch("subprocess.run", side_effect=fake_run_none):
        result_none = provenance.explain_provenance(path="/scratch/nowhere-notable")

    # Outcome 2: 'sudo_installed' — dpkg-owned, clean dpkg --verify.
    fake_run_sudo = _make_run_mock(
        dpkg_stdout=b"openssh-server: /usr/sbin/sshd\n", dpkg_rc=0,
    )
    with mock.patch("subprocess.run", side_effect=fake_run_sudo):
        result_sudo = provenance.explain_provenance(path="/usr/sbin/sshd")

    # Outcome 3: 'integrity_broken' — dpkg-owned, real md5-mismatch verify line.
    fake_run_broken = _make_run_mock(
        dpkg_stdout=b"somepkg: /the/target/path\n", dpkg_rc=0,
        dpkg_verify_stdout=b"??5?????? /the/target/path\n", dpkg_verify_rc=1,
    )
    with mock.patch("subprocess.run", side_effect=fake_run_broken):
        result_broken = provenance.explain_provenance(path="/the/target/path")

    for label, result in (
        ("none", result_none), ("sudo_installed", result_sudo),
        ("integrity_broken", result_broken),
    ):
        assert isinstance(result, dict), (
            f"{label}: explain_provenance did not return a dict: {result!r}"
        )
        assert "tier" in result and "reason" in result, (
            f"{label}: explain_provenance result missing 'tier'/'reason' keys: {result!r}"
        )
        assert isinstance(result["reason"], str) and result["reason"].strip(), (
            f"{label}: reason must be a non-empty string, got {result['reason']!r}"
        )

    assert result_none["tier"] == "none", f"result_none={result_none!r}"
    assert result_sudo["tier"] == "sudo_installed", f"result_sudo={result_sudo!r}"
    assert result_broken["tier"] == "integrity_broken", f"result_broken={result_broken!r}"

    reasons = {result_none["reason"], result_sudo["reason"], result_broken["reason"]}
    assert len(reasons) == 3, (
        f"the 3 outcomes' reason strings are not pairwise distinct — got "
        f"{[result_none['reason'], result_sudo['reason'], result_broken['reason']]!r}. "
        "A hardcoded/constant reason across every outcome would defeat the whole "
        "point of the mechanism (Spec #307: 'which axes were checked and why')."
    )

    # explain_provenance must reuse the SAME internal resolvers as
    # resolve_provenance — the two must never disagree on tier for the
    # identical input.
    with mock.patch("subprocess.run", side_effect=fake_run_broken):
        cross_check_tier = provenance.resolve_provenance(path="/the/target/path")
    assert cross_check_tier == result_broken["tier"], (
        f"resolve_provenance returned {cross_check_tier!r} but explain_provenance "
        f"returned tier {result_broken['tier']!r} for the IDENTICAL input — "
        "explain_provenance must reuse the same internal resolvers, never a "
        "divergent second implementation that could disagree."
    )


def test_explain_provenance_never_raises_on_garbage_input():
    """explain_provenance never raises, regardless of missing, wrong-typed,
    or empty arguments — mirrors resolve_provenance's own garbage-input
    resilience guarantee (DOD-12 in the Phase 1-3 tests above).

    DoD trace: DOD-1, DOD-25. Fails pre-implementation: AttributeError —
    provenance.py has no `explain_provenance` yet.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(dpkg_rc=1)
    garbage_calls = [
        {},
        {"path": None},
        {"path": 12345},
        {"port": "not-a-port"},
        {"port": object()},
        {"systemd_unit": 3.14},
        {"package": None},
    ]
    with mock.patch("subprocess.run", side_effect=fake_run):
        for kwargs in garbage_calls:
            try:
                result = provenance.explain_provenance(**kwargs)
            except Exception as exc:  # noqa: BLE001 — this IS the property under test
                pytest.fail(
                    f"explain_provenance(**{kwargs!r}) raised {exc!r}; it must "
                    "NEVER raise, even on garbage input."
                )
            assert isinstance(result, dict) and "tier" in result and "reason" in result, (
                f"explain_provenance(**{kwargs!r}) returned malformed result: {result!r}"
            )
            assert result["tier"] in (
                "sudo_installed", "operator_authorized", "integrity_broken", "none",
            ), (
                f"explain_provenance(**{kwargs!r}) returned non-tier value "
                f"{result['tier']!r}"
            )
            assert isinstance(result["reason"], str), (
                f"explain_provenance(**{kwargs!r}) returned non-string reason "
                f"{result['reason']!r}"
            )


def test_port_listener_lineage_returns_pid_exe_ppid_for_own_uid_listener():
    """port_listener_lineage resolves pid/exe/ppid for a real own-UID
    listener. Uses THIS TEST PROCESS's own real PID (os.getpid()) as the
    `ss -tlnp` owner PID, so the subsequent /proc reads (exe, ppid, cwd) hit
    genuine, live /proc entries — no filesystem mocking needed beyond the
    `ss -tlnp` PID resolution itself (which reuses `_own_uid_listener_pid`,
    per the spec's "no new PID mechanism" constraint).

    DoD trace: DOD-2, DOD-26. Fails pre-implementation: AttributeError —
    provenance.py has no `port_listener_lineage` yet.
    """
    provenance = _import_provenance()
    own_pid = os.getpid()
    ss_stdout = (
        b"State   Recv-Q  Send-Q     Local Address:Port      Peer Address:Port   Process\n"
        b"LISTEN  0       128            0.0.0.0:8642              0.0.0.0:*      "
        b"users:((\"python3\",pid=" + str(own_pid).encode() + b",fd=23))\n"
    )
    fake_run = _make_run_mock(ss_stdout=ss_stdout, ss_rc=0)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.port_listener_lineage(8642, proto="tcp")

    assert isinstance(result, dict), f"port_listener_lineage did not return a dict: {result!r}"
    for key in ("pid", "exe", "ppid", "parent_exe", "cwd", "available", "note"):
        assert key in result, f"port_listener_lineage result missing key {key!r}: {result!r}"

    assert result.get("available") is True, (
        f"expected available=True for a resolvable own-UID listener; got {result!r}"
    )
    assert result.get("pid") == own_pid, f"result={result!r}, expected pid={own_pid}"
    assert result.get("exe"), f"expected a non-empty 'exe' path; got {result!r}"
    assert result.get("ppid") is not None, f"expected a resolved 'ppid'; got {result!r}"


def test_port_listener_lineage_unavailable_when_no_own_uid_listener_found():
    """port_listener_lineage returns available=False (never fabricates a
    pid/exe/ppid) when no own-UID listener resolves for the port/proto —
    the port is either unbound or owned by a different UID. Reuses the
    module's existing `_SS_MIXED_OUTPUT` fixture (port 9999 has no
    users:(...) owner field shown at all).

    DoD trace: DOD-2, DOD-27 (fail-safe / best-effort). Fails
    pre-implementation: AttributeError — provenance.py has no
    `port_listener_lineage` yet.
    """
    provenance = _import_provenance()
    fake_run = _make_run_mock(ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0)
    with mock.patch("subprocess.run", side_effect=fake_run):
        result = provenance.port_listener_lineage(9999, proto="tcp")

    assert isinstance(result, dict), f"port_listener_lineage did not return a dict: {result!r}"
    for key in ("pid", "exe", "ppid", "parent_exe", "cwd", "available", "note"):
        assert key in result, f"port_listener_lineage result missing key {key!r}: {result!r}"

    assert result.get("available") is False, (
        f"expected available=False for a port with no own-UID listener; got {result!r}"
    )
    assert not result.get("pid"), (
        f"pid must not be fabricated when unavailable; got {result!r}"
    )
    assert not result.get("exe"), (
        f"exe must not be fabricated when unavailable; got {result!r}"
    )

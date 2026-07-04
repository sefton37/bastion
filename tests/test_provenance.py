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

All tests MUST FAIL before provenance.py exists (ModuleNotFoundError), or —
for the Phase 2 tests — before db.py creates the trust_events table
(sqlite3.OperationalError: no such table) or before resolve_provenance
implements the new `package` param / trust-event corroboration / own-UID
secondary-identity narrowing described below.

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
    """
    def _run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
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
        if "/proc/" in key and key.endswith("/exe"):
            if key in proc_exe_map:
                return proc_exe_map[key]
            raise FileNotFoundError(f"simulated: no such proc exe link: {key}")
        return _real_readlink(path, *args, **kwargs)

    return _fake_readlink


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
    operator_authorized ONLY when its PID->exe ALSO resolves a secondary
    identity (here: dpkg-owned).

    REWRITTEN for Spec #305's own-UID narrowing: own-UID ownership ALONE is
    no longer sufficient (security rationale — a raw backdoor listener bound
    under the operator's own UID must not be waved through merely because it
    happens to run as the operator). See
    test_resolve_provenance_own_uid_listener_without_secondary_identity_is_none
    for the adversarial false-negative this rule closes, and DOD-23's
    citation requirement in provenance.py. This is an intentional,
    security-motivated behavior CHANGE, not a regression: same test name
    (per the spec's explicit instruction), new fixture (a secondary identity
    is now required for the assertion to hold).

    DoD trace: DOD-8 (Phase 1 axis, composition-checked) / DOD-21 (Phase 2,
    rewritten fixture, Spec #305).
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))
    provenance = _import_provenance()
    import db as _db
    _db.init_bastion_db(tmp_path / "bastion.db")  # isolated, empty trust_events/repo_roots

    fake_run = _make_run_mock(
        ss_stdout=_SS_MIXED_OUTPUT, ss_rc=0, docker_rc=1, dpkg_rc=0,
    )
    fake_readlink = _make_readlink_mock({"/proc/4242/exe": "/usr/bin/python3.12"})
    with mock.patch("subprocess.run", side_effect=fake_run), \
         mock.patch("os.readlink", side_effect=fake_readlink):
        result = provenance.resolve_provenance(port=8642, proto="tcp", bind_ip="0.0.0.0")
    assert result == "operator_authorized", (
        f"own-UID listener on port 8642/tcp whose PID (4242) -> exe "
        f"(/usr/bin/python3.12) is dpkg-owned (a real secondary identity) "
        f"resolved {result!r}, expected 'operator_authorized' (Spec #305 "
        "own-UID narrowing: UID ownership PLUS a real secondary identity IS "
        "still authorized)."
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

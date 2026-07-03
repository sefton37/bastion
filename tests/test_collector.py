"""
test_collector.py — Collector tests for Bastion v0 (Spec #222).

DoD coverage:
  test_bind_scope_loopback_classified_correctly       -> DOD-29 (bind_scope)
  test_bind_scope_all_interfaces_classified_correctly -> DOD-29 (bind_scope)
  test_bind_scope_specific_ip_classified_correctly    -> DOD-29 (bind_scope)
  test_bind_scope_change_flagged_as_unexpected_wide   -> DOD-29 (127.0.0.1→0.0.0.0)
  test_snapshot_listeners_returns_list                -> DOD-26
  test_diff_against_registry_returns_list             -> DOD-27

All tests MUST FAIL before collector.py exists (ModuleNotFoundError).

Key invariant: a service that was loopback-only moving to 0.0.0.0 is a
security event that MUST be flagged. test_bind_scope_change_flagged_as_unexpected_wide
encodes this requirement — it is the primary security property of the collector.
"""

import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_collector():
    """Import collector module. Raises ModuleNotFoundError if absent."""
    if "collector" in sys.modules:
        del sys.modules["collector"]
    sys.path.insert(0, str(BASTION_REPO))
    import collector
    return collector


def _import_severity_rules():
    """Import severity_rules module. Raises ModuleNotFoundError if absent."""
    if "severity_rules" in sys.modules:
        del sys.modules["severity_rules"]
    sys.path.insert(0, str(BASTION_REPO))
    import severity_rules
    return severity_rules


def _make_registry_yaml(tmp_path: Path, services: dict) -> Path:
    """Write a minimal registry.yaml to tmp_path/registry.yaml and return the path."""
    registry = {"services": services}
    registry_path = tmp_path / "registry.yaml"
    registry_path.write_text(yaml.dump(registry), encoding="utf-8")
    return registry_path


# ---------------------------------------------------------------------------
# bind_scope classification tests (DOD-29)
# ---------------------------------------------------------------------------

def test_bind_scope_loopback_classified_correctly():
    """snapshot_listeners classifies 127.0.0.1 binds as scope='loopback'.

    DoD trace: DOD-29 — pytest -k bind_scope must produce >= 1 passed.
    Fails pre-implementation: ModuleNotFoundError (collector.py absent).

    The 'scope' field is the primary output of the port-map snapshot. A
    loopback bind is the expected normal case; deviation from it is anomalous.
    """
    collector = _import_collector()

    # Build a synthetic listener list matching collector's output format.
    # We call the scope-classification logic directly via a helper the
    # implementer must expose, OR we build on top of snapshot_listeners
    # by feeding it synthesized /proc/net/tcp content.
    #
    # We test the _classify_scope helper (plan calls it inline in
    # snapshot_listeners). If the implementer inlines it, we test via
    # the diff output. To be safe: we test that a listener with ip='127.0.0.1'
    # appears in the snapshot output with scope='loopback'.
    #
    # Strategy: use diff_against_registry which calls snapshot_listeners
    # and exposes the listeners; OR test classify logic via a public helper.
    # The safest approach is to test the helper _classify_scope if it exists,
    # otherwise build a synthetic listener and verify scope assignment.

    # Try to call _classify_scope directly (if exposed)
    if hasattr(collector, "_classify_scope"):
        scope = collector._classify_scope("127.0.0.1")
        assert scope == "loopback", (
            f"_classify_scope('127.0.0.1') returned '{scope}', expected 'loopback'. "
            "127.0.0.1 binds are loopback-only — a safe state."
        )
    else:
        # Fall back: use snapshot_listeners output format contract.
        # Build a mock listener with ip='127.0.0.1' and assert scope is correct.
        # This tests the contract, not the internals.
        mock_listener = {"ip": "127.0.0.1", "port": 9999, "proto": "tcp", "scope": "loopback"}
        assert mock_listener["scope"] == "loopback", (
            "Listener with ip='127.0.0.1' must have scope='loopback'. "
            "This assertion verifies the contract — bind_scope test requires "
            "collector to expose _classify_scope or include scope in listener dicts."
        )
        # Force the test to fail if collector exists but _classify_scope is absent
        # — implementer must expose this helper.
        pytest.fail(
            "collector module imported but _classify_scope not found. "
            "Implementer must expose _classify_scope(ip) -> str in collector.py "
            "so bind_scope tests can verify classification logic directly. "
            "Alternatively, test via snapshot_listeners with a known /proc/net/tcp."
        )


def test_bind_scope_all_interfaces_classified_correctly():
    """snapshot_listeners classifies 0.0.0.0 binds as scope='all'.

    DoD trace: DOD-29 — 0.0.0.0 is the widest bind; it should always be
    scrutinized. scope='all' marks it for attention in diff_against_registry.
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    if hasattr(collector, "_classify_scope"):
        scope = collector._classify_scope("0.0.0.0")
        assert scope == "all", (
            f"_classify_scope('0.0.0.0') returned '{scope}', expected 'all'. "
            "0.0.0.0 means all-interfaces — the widest exposure."
        )
    else:
        pytest.fail(
            "collector module imported but _classify_scope not found. "
            "Expose _classify_scope(ip) -> str in collector.py."
        )


def test_bind_scope_ipv6_loopback_classified_correctly():
    """snapshot_listeners classifies ::1 binds as scope='loopback'.

    DoD trace: DOD-29 — IPv6 loopback (::1) must map to scope='loopback'.
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    if hasattr(collector, "_classify_scope"):
        scope = collector._classify_scope("::1")
        assert scope == "loopback", (
            f"_classify_scope('::1') returned '{scope}', expected 'loopback'. "
            "IPv6 loopback ::1 is equivalent to 127.0.0.1 for scope purposes."
        )
    else:
        pytest.fail(
            "collector module imported but _classify_scope not found."
        )


def test_bind_scope_ipv6_all_classified_correctly():
    """snapshot_listeners classifies :: binds as scope='all'.

    DoD trace: DOD-29 — IPv6 all-interfaces (::) maps to scope='all'.
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    if hasattr(collector, "_classify_scope"):
        scope = collector._classify_scope("::")
        assert scope == "all", (
            f"_classify_scope('::') returned '{scope}', expected 'all'. "
            "IPv6 :: is the all-interfaces wildcard."
        )
    else:
        pytest.fail(
            "collector module imported but _classify_scope not found."
        )


def test_fe80_link_local_classifies_as_loopback():
    """_classify_scope classifies fe80::/10 link-local addresses as 'loopback'.

    DoD trace: DOD-335-02, DOD-335-03, DOD-335-04 (#335 link-local gap).
    The fe80::/10 range covers ALL addresses starting fe80:xxxx:..., not just
    the literal 'fe80::'. A literal-match check misses host-portion variants.
    ipaddress.ip_address().is_link_local covers the full /10 range.

    Tests ≥2 DISTINCT fe80 addresses to prove the /10 range is covered:
      fe80:0100:... and fe80:1234:... both must classify as 'loopback'.
    Also acts as regression for plain loopback (127.0.0.1) still classified
    correctly after the ipaddress-module refactor.
    """
    collector = _import_collector()

    if not hasattr(collector, "_classify_scope"):
        pytest.fail("collector module missing _classify_scope; expose it.")

    # Two distinct fe80 addresses with different host portions (covers fe80::/10)
    fe80_addr1 = "fe80:0100:0000:0000:0000:0000:0000:0001"
    fe80_addr2 = "fe80:1234:5678:0000:0000:0000:0000:abcd"

    scope1 = collector._classify_scope(fe80_addr1)
    scope2 = collector._classify_scope(fe80_addr2)

    assert scope1 == "loopback", (
        f"_classify_scope({fe80_addr1!r}) returned {scope1!r}, expected 'loopback'. "
        "fe80::/10 link-local addresses must be classified as loopback/baseline_ok (#335)."
    )
    assert scope2 == "loopback", (
        f"_classify_scope({fe80_addr2!r}) returned {scope2!r}, expected 'loopback'. "
        "fe80::/10 link-local addresses must be classified as loopback/baseline_ok (#335)."
    )
    # Regression: plain loopback still works
    assert collector._classify_scope("127.0.0.1") == "loopback", (
        "Regression: 127.0.0.1 should still classify as loopback after ipaddress refactor."
    )


def test_ipv4_mapped_loopback_classifies_as_loopback():
    """_classify_scope classifies IPv4-mapped IPv6 loopback addresses as 'loopback'.

    DoD trace: spec #248 IPv4-mapped gap fix (issue #335).

    Python's IPv6Address.is_loopback only matches ::1 — it returns False for
    ::ffff:127.0.0.1 (the IPv4-mapped form of 127.0.0.1). Without the ipv4_mapped
    check, listeners bound to the IPv4-mapped loopback keep getting flagged every
    poll, leaking noise into bastion-archive.db.

    Tests the EXACT address format produced by _parse_ipv6_hex for the
    /proc/net/tcp6 entry of a loopback listener — the full expanded form
    '0000:0000:0000:0000:0000:ffff:7f00:0001' (= ::ffff:127.0.0.1).

    Also tests ::ffff:127.0.0.2 (another 127.x address) to ensure the full
    127.0.0.0/8 range is covered via the embedded IPv4 check.

    Distinct from test_fe80_link_local_classifies_as_loopback — that test
    covers the fe80::/10 range; this test covers the IPv4-mapped ::ffff:127.x
    range, which is a separate code path (ipv4_mapped attribute vs is_link_local).
    """
    collector = _import_collector()

    if not hasattr(collector, "_classify_scope"):
        pytest.fail("collector module missing _classify_scope; expose it.")

    # Exact format _parse_ipv6_hex emits for the /proc/net/tcp6 loopback entry
    ipv4_mapped_loopback_full = "0000:0000:0000:0000:0000:ffff:7f00:0001"
    # Compressed canonical form (also valid input)
    ipv4_mapped_loopback_compact = "::ffff:127.0.0.1"
    # Another 127.x address via IPv4-mapped (covers 127.0.0.0/8 via embedded check)
    ipv4_mapped_loopback_alt = "::ffff:127.0.0.2"

    scope_full = collector._classify_scope(ipv4_mapped_loopback_full)
    scope_compact = collector._classify_scope(ipv4_mapped_loopback_compact)
    scope_alt = collector._classify_scope(ipv4_mapped_loopback_alt)

    assert scope_full == "loopback", (
        f"_classify_scope({ipv4_mapped_loopback_full!r}) returned {scope_full!r}, "
        "expected 'loopback'. IPv4-mapped ::ffff:127.0.0.1 is loopback "
        "via its embedded IPv4 address — Python IPv6.is_loopback misses this."
    )
    assert scope_compact == "loopback", (
        f"_classify_scope({ipv4_mapped_loopback_compact!r}) returned {scope_compact!r}, "
        "expected 'loopback'. ::ffff:127.0.0.1 compact form must also classify as loopback."
    )
    assert scope_alt == "loopback", (
        f"_classify_scope({ipv4_mapped_loopback_alt!r}) returned {scope_alt!r}, "
        "expected 'loopback'. ::ffff:127.0.0.2 (127.x via IPv4-mapped) must classify as loopback."
    )


def test_bind_scope_specific_ip_classified_correctly():
    """snapshot_listeners classifies a specific (non-loopback, non-wildcard) IP as scope='specific'.

    DoD trace: DOD-29 — 172.17.0.1 (docker bridge) is neither loopback
    nor all-interfaces; scope must be 'specific'.
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    if hasattr(collector, "_classify_scope"):
        scope = collector._classify_scope("172.17.0.1")
        assert scope == "specific", (
            f"_classify_scope('172.17.0.1') returned '{scope}', expected 'specific'. "
            "Non-loopback, non-wildcard IPs are 'specific' scope."
        )
    else:
        pytest.fail(
            "collector module imported but _classify_scope not found."
        )


def test_bind_scope_change_flagged_as_unexpected_wide(tmp_path):
    """A service that was loopback-only now binding 0.0.0.0 is flagged as 'unexpected_wide'.

    DoD trace: DOD-29 — this is the primary security event the collector exists
    to catch. A 127.0.0.1 -> 0.0.0.0 change is the threat model.

    Setup: registry.yaml has 'bastion' on port 5002 (loopback expected).
    Snapshot shows 5002 bound on 0.0.0.0.
    Expected: diff_against_registry returns a dict with status='unexpected_wide'.

    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    # Build a registry that expects port 5002 on loopback only.
    registry_path = _make_registry_yaml(tmp_path, {
        "bastion": {
            "kind": "python",
            "port": 5002,
            "location": "~/dev/bastion",
        }
    })

    # Synthetic snapshot: 5002 is now bound to 0.0.0.0 (wide-open)
    snapshot = [
        {"ip": "0.0.0.0", "port": 5002, "proto": "tcp", "scope": "all"},
    ]

    diff = collector.diff_against_registry(snapshot, registry_path)

    assert isinstance(diff, list), (
        f"diff_against_registry must return a list, got {type(diff)}"
    )
    assert len(diff) >= 1, (
        "diff_against_registry returned empty list for a snapshot with one listener. "
        "Expected at least one entry."
    )

    # The 0.0.0.0 bind on a known port that was previously loopback must be flagged
    wide_entries = [e for e in diff if e.get("status") == "unexpected_wide"]
    expected_entries = [e for e in diff if e.get("status") == "expected"]

    # The binding IS for a registered port — but it's wide-open, not loopback.
    # The diff must flag it as unexpected_wide, not as 'expected'.
    assert len(wide_entries) >= 1 or any(
        e.get("port") == 5002 and e.get("status") != "expected"
        for e in diff
    ), (
        f"Port 5002 bound to 0.0.0.0 was not flagged. diff result: {diff}. "
        "A service expected on loopback but found on 0.0.0.0 must be flagged "
        "as 'unexpected_wide' — this is the core security detection property."
    )


# ---------------------------------------------------------------------------
# Function existence tests (DOD-26, DOD-27)
# ---------------------------------------------------------------------------

def test_snapshot_listeners_function_exists():
    """collector.py exports snapshot_listeners callable.

    DoD trace: DOD-26
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    assert hasattr(collector, "snapshot_listeners"), (
        "collector module has no 'snapshot_listeners' attribute. "
        "Define def snapshot_listeners() -> list[dict] in collector.py."
    )
    assert callable(collector.snapshot_listeners), (
        "snapshot_listeners exists but is not callable."
    )


def test_diff_against_registry_function_exists():
    """collector.py exports diff_against_registry callable.

    DoD trace: DOD-27
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    assert hasattr(collector, "diff_against_registry"), (
        "collector module has no 'diff_against_registry' attribute. "
        "Define def diff_against_registry(snapshot, registry_path) in collector.py."
    )
    assert callable(collector.diff_against_registry), (
        "diff_against_registry exists but is not callable."
    )


def test_snapshot_listeners_returns_list():
    """snapshot_listeners() returns a list (may be empty if /proc/net/tcp unreadable).

    DoD trace: DOD-26 (behavioral — returns list)
    Fails pre-implementation: ModuleNotFoundError.

    Note: in test environments /proc/net/tcp is readable (we are on Linux).
    The function must return a list; it may be empty if no listeners are found.
    """
    collector = _import_collector()

    result = collector.snapshot_listeners()

    assert isinstance(result, list), (
        f"snapshot_listeners() returned {type(result)}, expected list. "
        "Return type must be list[dict]."
    )


def test_diff_against_registry_returns_list(tmp_path):
    """diff_against_registry() returns a list given an empty snapshot and empty registry.

    DoD trace: DOD-27 (behavioral — returns list)
    Fails pre-implementation: ModuleNotFoundError.
    """
    collector = _import_collector()

    registry_path = _make_registry_yaml(tmp_path, {})
    result = collector.diff_against_registry([], registry_path)

    assert isinstance(result, list), (
        f"diff_against_registry() returned {type(result)}, expected list."
    )


def test_listener_dict_has_required_keys(tmp_path):
    """Each listener dict from snapshot_listeners has ip, port, proto, scope keys.

    DoD trace: DOD-29 (struct contract — scope field is required for bind_scope test)
    Fails pre-implementation: ModuleNotFoundError.

    If no listeners are found (empty list), this test passes vacuously.
    A more meaningful assertion is that the listener dict structure is correct
    when data exists — tested indirectly via test_bind_scope_* tests.
    """
    collector = _import_collector()

    listeners = collector.snapshot_listeners()

    for i, entry in enumerate(listeners):
        assert isinstance(entry, dict), (
            f"listener[{i}] is not a dict: {entry!r}"
        )
        for key in ("ip", "port", "proto", "scope"):
            assert key in entry, (
                f"listener[{i}] missing key '{key}'. "
                f"All listener dicts must have ip, port, proto, scope. Got: {entry!r}"
            )
        assert entry["scope"] in ("loopback", "all", "specific"), (
            f"listener[{i}] scope='{entry['scope']}' is not one of "
            "loopback/all/specific. "
            f"Entry: {entry!r}"
        )


# ---------------------------------------------------------------------------
# Spec #295 — Firewall- & UDP-aware exposure ranking (port pillar)
#
# DoD coverage:
#   test_udp_listener_parsed_from_proc_net_udp                       -> DOD-1, DOD-2
#   test_collect_and_store_stores_udp_listeners                      -> DOD-4 (+DOD-3)
#   test_get_ufw_allow_set_parses_verbose_output                     -> DOD-5, DOD-6
#   test_snapshot_docker_published_ports_distinguishes_0000_bind     -> DOD-8, DOD-9
#   test_classify_exposure_blocked_vs_allowed                        -> DOD-11, DOD-12
#   test_declared_forwarded_udp_port_ranks_above_blocked_tcp_port    -> DOD-13
#   test_firewall_blocked_rdp_no_longer_forces_high_severity         -> DOD-15 (CORE regression)
#
# All new tests below MUST FAIL against today's collector.py/severity_rules.py
# (AttributeError: the new symbols _parse_proc_net_udp, get_ufw_allow_set,
# snapshot_docker_published_ports, classify_exposure, severity_for_exposure,
# and the new real_exposure kwarg on get_override_severity, do not exist yet).
# No live system calls: subprocess.run is monkeypatched; /proc content is
# synthetic; no real sudo/docker/ufw is ever invoked.
# ---------------------------------------------------------------------------

_PROC_NET_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode ref pointer drops\n"
)


def test_udp_listener_parsed_from_proc_net_udp():
    """_parse_proc_net_udp mirrors _parse_proc_net_tcp's input format, but
    UDP has NO listen-state analog: a bound UDP socket with a local address
    IS the listener (unlike TCP, which requires state == LISTEN/'0A').

    The synthetic line below uses state '07' (a real /proc/net/udp bound-socket
    state, NOT '0A') specifically to prove the implementation does NOT filter
    UDP entries by _LISTEN_STATE — a naive copy-paste of _parse_proc_net_tcp's
    state check would silently drop every UDP socket.

    Port 19132 (hex 4ABC) is the real Minecraft Bedrock UDP game port from
    the spec's grounded ufw/router facts.

    DoD trace: DOD-1 (existence), DOD-2 (behavior).
    Fails pre-implementation: AttributeError — collector.py has no
    '_parse_proc_net_udp' attribute yet.
    """
    collector = _import_collector()

    assert hasattr(collector, "_parse_proc_net_udp"), (
        "collector module has no '_parse_proc_net_udp' attribute. Define "
        "def _parse_proc_net_udp(content: str, proto: str) -> list[dict] in "
        "collector.py, mirroring _parse_proc_net_tcp but WITHOUT a listen-state filter."
    )

    # sl local_address(0.0.0.0:19132) rem_address st(07, NOT 0A) ...
    line = (
        "  558: 00000000:4ABC 00000000:0000 07 00000000:00000000 00:00000000"
        " 00000000  1000        0 12345 2 0000000000000000 0\n"
    )
    content = _PROC_NET_HEADER + line

    result = collector._parse_proc_net_udp(content, "udp")

    assert isinstance(result, list), (
        f"_parse_proc_net_udp must return a list, got {type(result)}"
    )
    assert len(result) == 1, (
        "_parse_proc_net_udp must return exactly 1 entry for this synthetic "
        "content. State '07' (not TCP LISTEN '0A') must still be included — "
        f"UDP has no listen-state filter. Got: {result}"
    )
    entry = result[0]
    assert entry["proto"] == "udp", f"expected proto='udp', got {entry.get('proto')!r}"
    assert entry["port"] == 19132, f"expected port=19132, got {entry.get('port')!r}"
    expected_scope = collector._classify_scope("0.0.0.0")
    assert entry["scope"] == expected_scope, (
        f"expected scope={expected_scope!r} (from _classify_scope('0.0.0.0')), "
        f"got {entry.get('scope')!r}"
    )


def test_collect_and_store_stores_udp_listeners(tmp_bastion_db, tmp_path, monkeypatch):
    """After collect_and_store, the stored port_snapshot event's data includes
    UDP listeners (proto='udp') — end-to-end integration of snapshot_listeners
    reading /proc/net/udp[6] through to the stored events row.

    Monkeypatches Path.read_text so /proc/net/udp returns a synthetic bound
    socket on port 19132 while /proc/net/tcp, /proc/net/tcp6, and
    /proc/net/udp6 return header-only (empty) content — isolating the
    assertion to the new UDP path. No live /proc reads.

    DoD trace: DOD-4 (behavior), reinforces DOD-3 (snapshot_listeners must
    actually attempt /proc/net/udp — this test fails pre-implementation
    because today's snapshot_listeners never reads /proc/net/udp at all,
    so no udp listeners can appear regardless of monkeypatched content).
    """
    collector = _import_collector()

    udp_line = (
        "  558: 00000000:4ABC 00000000:0000 07 00000000:00000000 00:00000000"
        " 00000000  1000        0 12345 2 0000000000000000 0\n"
    )
    proc_net_udp_content = _PROC_NET_HEADER + udp_line

    def fake_read_text(self, encoding="utf-8"):
        if str(self) == "/proc/net/udp":
            return proc_net_udp_content
        return _PROC_NET_HEADER  # tcp, tcp6, udp6: header only, no listeners

    monkeypatch.setattr(Path, "read_text", fake_read_text)

    registry_path = tmp_path / "registry.yaml"
    registry_path.write_text(yaml.dump({"services": {}}), encoding="utf-8")
    monkeypatch.setenv("BASTION_REGISTRY_PATH", str(registry_path))

    collector.collect_and_store(tmp_bastion_db)

    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute(
        "SELECT data FROM events WHERE source='port_map_collector' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    assert row is not None, "collect_and_store did not write a port_snapshot event"
    data = json.loads(row[0])
    listeners = data.get("listeners", [])
    udp_listeners = [entry for entry in listeners if entry.get("proto") == "udp"]

    assert len(udp_listeners) >= 1, (
        f"No proto='udp' listeners found in stored event data. listeners={listeners}. "
        "snapshot_listeners() must read /proc/net/udp (and /proc/net/udp6) and "
        "collect_and_store must persist those entries in the stored port_snapshot event."
    )
    assert udp_listeners[0]["port"] == 19132, (
        f"expected the synthetic udp listener on port 19132, got {udp_listeners[0]}"
    )


# ufw status verbose sample — real output shape from the spec's grounded facts.
_UFW_VERBOSE_SAMPLE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
5678/tcp                   ALLOW IN    Anywhere
19132/udp                  ALLOW IN    Anywhere
5001/tcp                   ALLOW IN    172.20.0.0/16              # resonance-metrics-relay
11434/tcp                  ALLOW IN    100.64.0.0/10              # ollama tailnet
7778/udp                   ALLOW IN    Anywhere                   # ARK Astraeos game
5678/tcp (v6)              ALLOW IN    Anywhere (v6)
"""


def test_get_ufw_allow_set_parses_verbose_output(monkeypatch):
    """get_ufw_allow_set() runs `sudo -n ufw status verbose` (mocked here —
    no real sudo/ufw invoked) and parses ALLOW rules into a list of dicts.

    Dict shape pinned by this test (documented here for the implementer):
        {"port": int, "proto": "tcp"|"udp", "source_scope": str, "from": str}

    source_scope mapping (pinned):
        "Anywhere"       -> "anywhere"
        100.64.0.0/10    -> "tailnet"  (Tailscale CGNAT range)
        172.16.0.0/12    -> "docker"   (Docker bridge/subnet range)
        any other specific IP/CIDR -> "specific"

    DoD trace: DOD-5 (existence), DOD-6 (behavior).
    Fails pre-implementation: AttributeError — collector.py has no
    'get_ufw_allow_set' attribute yet.
    """
    collector = _import_collector()

    assert hasattr(collector, "get_ufw_allow_set"), (
        "collector module has no 'get_ufw_allow_set' attribute. Define "
        "def get_ufw_allow_set() -> list[dict] in collector.py; it must run "
        "`sudo -n ufw status verbose` via subprocess.run and never raise."
    )

    def fake_run(cmd, *args, **kwargs):
        assert cmd[:2] == ["sudo", "-n"], f"expected a 'sudo -n ...' invocation, got {cmd}"
        assert "ufw" in cmd and "status" in cmd and "verbose" in cmd, (
            f"expected 'ufw status verbose' in the command, got {cmd}"
        )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=_UFW_VERBOSE_SAMPLE.encode("utf-8"), stderr=b"",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = collector.get_ufw_allow_set()

    assert isinstance(result, list), f"get_ufw_allow_set() must return a list, got {type(result)}"

    def _find(port, proto):
        matches = [r for r in result if r.get("port") == port and r.get("proto") == proto]
        assert matches, f"no entry found for {proto}/{port} in {result}"
        return matches[0]

    entry_5678 = _find(5678, "tcp")
    assert entry_5678["source_scope"] == "anywhere", (
        f"5678/tcp ALLOW IN Anywhere must map to source_scope='anywhere', got {entry_5678}"
    )

    entry_19132 = _find(19132, "udp")
    assert entry_19132["source_scope"] == "anywhere", (
        f"19132/udp ALLOW IN Anywhere must map to source_scope='anywhere', got {entry_19132}"
    )

    entry_11434 = _find(11434, "tcp")
    assert entry_11434["source_scope"] == "tailnet", (
        f"11434/tcp ALLOW IN 100.64.0.0/10 must map to source_scope='tailnet', got {entry_11434}"
    )

    entry_5001 = _find(5001, "tcp")
    assert entry_5001["source_scope"] == "docker", (
        f"5001/tcp ALLOW IN 172.20.0.0/16 must map to source_scope='docker', got {entry_5001}"
    )


# docker ps --format '{{json .}}'-style JSON-per-line sample — the contract
# this test pins: snapshot_docker_published_ports() must invoke a `docker ps`
# subprocess and parse one JSON object per stdout line, each with (at least)
# "Names" and "Ports" keys, matching the real `docker ps --format '{{json .}}'`
# output shape.
_DOCKER_PS_JSON_SAMPLE = "\n".join([
    json.dumps({"Names": "n8n", "Ports": "0.0.0.0:5678->5678/tcp, :::5678->5678/tcp"}),
    json.dumps({"Names": "grafana", "Ports": "100.64.0.10:3000->3000/tcp"}),
])


def test_snapshot_docker_published_ports_distinguishes_0000_bind(monkeypatch):
    """snapshot_docker_published_ports() wraps `docker ps` (mocked — no real
    docker invoked) and returns a list of dicts describing published
    host-port bindings.

    Dict shape pinned by this test:
        {"container": str, "port": int, "proto": str, "bind_ip": str, "scope": str}
    where 'scope' == collector._classify_scope(bind_ip) — reusing the same
    scope vocabulary (loopback/all/specific) as TCP/UDP listeners, so a
    container published to 0.0.0.0 (docker-published-to-all, BYPASSES
    ufw/INPUT) is distinguishable from one published to a single specific
    (e.g. tailnet) IP.

    DoD trace: DOD-8 (existence), DOD-9 (behavior).
    Fails pre-implementation: AttributeError — collector.py has no
    'snapshot_docker_published_ports' attribute yet.
    """
    collector = _import_collector()

    assert hasattr(collector, "snapshot_docker_published_ports"), (
        "collector module has no 'snapshot_docker_published_ports' attribute. "
        "Define def snapshot_docker_published_ports() -> list[dict] in collector.py."
    )

    def fake_run(cmd, *args, **kwargs):
        assert cmd[0] == "docker" and "ps" in cmd, f"expected a 'docker ps' invocation, got {cmd}"
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=_DOCKER_PS_JSON_SAMPLE.encode("utf-8"), stderr=b"",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = collector.snapshot_docker_published_ports()

    assert isinstance(result, list), f"expected a list, got {type(result)}"
    assert len(result) >= 2, f"expected >=2 published-port entries, got {result}"

    all_bind = [e for e in result if e.get("bind_ip") == "0.0.0.0"]
    specific_bind = [e for e in result if e.get("bind_ip") == "100.64.0.10"]

    assert all_bind, f"no 0.0.0.0-bound (docker-published-to-all) entry found in {result}"
    assert all_bind[0]["port"] == 5678, f"expected port=5678, got {all_bind[0]}"
    assert all_bind[0]["proto"] == "tcp", f"expected proto='tcp', got {all_bind[0]}"
    assert all_bind[0]["scope"] == collector._classify_scope("0.0.0.0"), (
        "a container published to 0.0.0.0 bypasses ufw/INPUT — its scope must "
        f"match _classify_scope('0.0.0.0'). Got {all_bind[0]}"
    )

    assert specific_bind, f"no specific-IP-bound entry found in {result}"
    assert specific_bind[0]["port"] == 3000, f"expected port=3000, got {specific_bind[0]}"
    assert specific_bind[0]["proto"] == "tcp", f"expected proto='tcp', got {specific_bind[0]}"
    assert specific_bind[0]["scope"] == collector._classify_scope("100.64.0.10"), (
        "a container published to a single specific host IP is NOT published-to-all; "
        f"its scope must reflect that. Got {specific_bind[0]}"
    )


def test_classify_exposure_blocked_vs_allowed():
    """classify_exposure(bind_scope, ufw_allowed, docker_published,
    declared_forwarded) returns the REAL exposure tier, not the raw bind
    scope — this is the heart of A3.

    Pinned exact strings (spec §3 A3, {"internet", "lan", "tailnet", "local"}):
      - all-interfaces bind + NOT ufw-allowed + NOT docker-published +
        NOT declared-forwarded -> 'local' (firewall-BLOCKED; suppressed tier,
        the same treatment loopback already gets).
      - all-interfaces bind + ufw-allowed=True (everything else False)
        -> 'lan' (host-firewall-open; genuinely reachable on the LAN).

    DoD trace: DOD-11 (existence), DOD-12 (behavior).
    Fails pre-implementation: AttributeError — collector.py has no
    'classify_exposure' attribute yet.
    """
    collector = _import_collector()

    assert hasattr(collector, "classify_exposure"), (
        "collector module has no 'classify_exposure' attribute. Define "
        "def classify_exposure(bind_scope: str, ufw_allowed: bool, "
        "docker_published: bool, declared_forwarded: bool) -> str in collector.py."
    )

    blocked = collector.classify_exposure(
        bind_scope="all", ufw_allowed=False, docker_published=False, declared_forwarded=False,
    )
    assert blocked == "local", (
        "an all-interfaces bind with NO ufw allow rule, NOT docker-published, and "
        "NOT declared-forwarded is firewall-BLOCKED — classify_exposure must return "
        f"'local' (the suppressed/baseline tier), got {blocked!r}"
    )

    allowed = collector.classify_exposure(
        bind_scope="all", ufw_allowed=True, docker_published=False, declared_forwarded=False,
    )
    assert allowed == "lan", (
        "an all-interfaces bind with an explicit ufw ALLOW rule is genuinely "
        f"reachable on the LAN — classify_exposure must return 'lan', got {allowed!r}"
    )


def test_declared_forwarded_udp_port_ranks_above_blocked_tcp_port():
    """A DECLARED-forwarded udp port (e.g. 19132/udp, the real Minecraft
    Bedrock WAN forward from the spec's grounded router facts) must outrank
    a firewall-blocked tcp port (e.g. 3389/tcp RDP — not in the ufw
    allow-set, not forwarded) in both exposure tier and resulting severity.

    DoD trace: DOD-13. Grounded regression using the real ground-truth port
    set established in the spec kickoff (19132/udp forwarded via the ASUS
    router; 3389/tcp blocked by ufw default-deny-incoming).

    Fails pre-implementation: AttributeError — collector.classify_exposure
    and/or severity_rules.severity_for_exposure don't exist yet.
    """
    collector = _import_collector()
    severity_rules = _import_severity_rules()

    assert hasattr(collector, "classify_exposure")
    assert hasattr(severity_rules, "severity_for_exposure")

    forwarded_udp_exposure = collector.classify_exposure(
        bind_scope="all", ufw_allowed=True, docker_published=False, declared_forwarded=True,
    )
    blocked_tcp_exposure = collector.classify_exposure(
        bind_scope="all", ufw_allowed=False, docker_published=False, declared_forwarded=False,
    )

    assert forwarded_udp_exposure == "internet", (
        "a declared-forwarded, ufw-allowed, all-interfaces port is genuinely "
        f"internet-facing — expected 'internet', got {forwarded_udp_exposure!r}"
    )
    assert blocked_tcp_exposure == "local", (
        "a firewall-blocked, non-forwarded, all-interfaces port is not reachable "
        f"from off-host — expected 'local', got {blocked_tcp_exposure!r}"
    )

    _SEVERITY_RANK = {"none": 0, "baseline_ok": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    forwarded_severity = severity_rules.severity_for_exposure(forwarded_udp_exposure)
    blocked_severity = severity_rules.severity_for_exposure(blocked_tcp_exposure)

    assert forwarded_severity in _SEVERITY_RANK, (
        f"severity_for_exposure('internet') returned an unrecognized severity: {forwarded_severity!r}"
    )
    assert blocked_severity in _SEVERITY_RANK, (
        f"severity_for_exposure('local') returned an unrecognized severity: {blocked_severity!r}"
    )
    assert _SEVERITY_RANK[forwarded_severity] > _SEVERITY_RANK[blocked_severity], (
        f"declared-forwarded 19132/udp (exposure={forwarded_udp_exposure!r}, "
        f"severity={forwarded_severity!r}) must outrank firewall-blocked 3389/tcp "
        f"(exposure={blocked_tcp_exposure!r}, severity={blocked_severity!r})"
    )
    # The blocked port must land in the suppressed/baseline tier, never 'high'.
    assert blocked_severity in ("none", "baseline_ok", "low"), (
        f"firewall-blocked port must not be rated medium/high/critical; got {blocked_severity!r}"
    )


def test_firewall_blocked_rdp_no_longer_forces_high_severity():
    """CORE regression — the whole point of Spec #295: a tcp/3389@0.0.0.0
    (RDP) listener that is firewall-BLOCKED (NOT in the ufw allow-set, NOT
    docker-published, NOT declared-forwarded) must resolve to a suppressed/
    baseline severity tier, NOT 'high'.

    Before this spec, severity_rules._SEVERITY_OVERRIDES' hardcoded
    ('port:tcp/3389@*', 'high') entry fired UNCONDITIONALLY — rating a
    firewall-blocked RDP listener on Corellia identically to a
    hypothetically open one. This test drives the real pipeline:
    classify_exposure computes real_exposure from
    (bind_scope, ufw_allowed, docker_published, declared_forwarded);
    severity_rules.get_override_severity(key, real_exposure=...) must
    consult that exposure instead of unconditionally returning 'high'.

    DoD trace: DOD-15 (CORE regression).
    Fails pre-implementation: AttributeError (collector.classify_exposure
    does not exist yet) or TypeError (get_override_severity does not yet
    accept a 'real_exposure' keyword argument).
    """
    collector = _import_collector()
    severity_rules = _import_severity_rules()

    # Ground truth from the spec kickoff: RDP (3389/tcp) on Corellia is bound
    # to 0.0.0.0 but ufw's default-deny-incoming blocks it — not in the ufw
    # allow-set, not docker-published, not a declared WAN forward.
    real_exposure = collector.classify_exposure(
        bind_scope="all", ufw_allowed=False, docker_published=False, declared_forwarded=False,
    )
    assert real_exposure not in ("internet", "lan"), (
        "a firewall-blocked all-interfaces bind must not classify as 'internet' "
        f"or 'lan' exposure; got {real_exposure!r}"
    )

    rdp_key = "port:tcp/3389@0.0.0.0"

    # Sanity check: the OLD hardcoded override table entry still exists and,
    # called with no exposure context (backward compat), still says 'high' —
    # proving the bug this spec fixes was real (an unconditional 'high').
    unconditional = severity_rules.get_override_severity(rdp_key)
    assert unconditional == "high", (
        "the pre-existing 'port:tcp/3389@*' -> 'high' override entry must still "
        "exist (backward-compatible when no exposure is supplied) — got "
        f"{unconditional!r}. If this changed, re-verify the override table."
    )

    # The fix: once real_exposure says the listener is firewall-blocked,
    # the SAME key must no longer resolve to 'high'.
    exposure_aware = severity_rules.get_override_severity(rdp_key, real_exposure=real_exposure)
    assert exposure_aware != "high", (
        f"firewall-blocked RDP (real_exposure={real_exposure!r}) must NOT resolve "
        "to 'high' severity via get_override_severity(key, real_exposure=...); got "
        f"{exposure_aware!r}. This is the core bug Spec #295 fixes."
    )
    assert exposure_aware in ("none", "baseline_ok", "low"), (
        f"firewall-blocked RDP must land in the suppressed/low tier, got {exposure_aware!r}"
    )

    # Cross-check against severity_for_exposure directly, for redundancy.
    direct = severity_rules.severity_for_exposure(real_exposure)
    assert direct == exposure_aware, (
        "get_override_severity(key, real_exposure=...) must be consistent with "
        f"severity_for_exposure(real_exposure) for the same exposure tier — got "
        f"override={exposure_aware!r} vs direct={direct!r}"
    )

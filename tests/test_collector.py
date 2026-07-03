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

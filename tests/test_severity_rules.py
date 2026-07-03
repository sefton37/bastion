"""
test_severity_rules.py — Severity rules tests for Bastion Spec #295
(Firewall- & UDP-aware exposure ranking, port pillar).

severity_rules.py had ZERO test coverage before this spec (grounded fact,
verified via `grep -rln severity_rules tests/` -> no matches at spec time).

DoD coverage:
  test_severity_for_exposure_maps_each_tier_to_pinned_severity -> DOD-16, DOD-17
  test_rdp_override_is_exposure_conditional                    -> DOD-17 (+ DOD-15 companion)

All tests below MUST FAIL against today's severity_rules.py:
  - severity_for_exposure does not exist yet (AttributeError).
  - get_override_severity does not yet accept a 'real_exposure' keyword
    argument (TypeError).

No subprocess, no filesystem, no DB — these are pure-function tests.
"""

import sys
from pathlib import Path

BASTION_REPO = Path(__file__).resolve().parent.parent


def _import_severity_rules():
    """Import severity_rules module. Raises ModuleNotFoundError if absent."""
    if "severity_rules" in sys.modules:
        del sys.modules["severity_rules"]
    sys.path.insert(0, str(BASTION_REPO))
    import severity_rules
    return severity_rules


def test_severity_for_exposure_maps_each_tier_to_pinned_severity():
    """severity_for_exposure(real_exposure) maps each of the 4 exposure tiers
    to its intended severity, per spec #295 §3 A3:

        'internet' -> 'high'        (declared-forwarded / genuinely internet-facing)
        'lan'      -> 'medium'      (ufw-open all-interfaces; reachable on the LAN
                                      but not the open internet — spec text allows
                                      medium/high here; 'medium' is the pinned choice)
        'tailnet'  -> 'low'         (tailnet/docker-subnet-scoped)
        'local'    -> 'baseline_ok' (firewall-blocked-or-loopback; the same
                                      suppression sentinel build_analyze_payload
                                      already drops for loopback listeners)

    Pins EXACT output strings — these feed directly into the daemon's
    severity-override call site and the analyzer's salience filter; a
    drifted string silently breaks suppression.

    DoD trace: DOD-16 (existence), DOD-17 (behavior).
    Fails pre-implementation: AttributeError — severity_rules.py has no
    'severity_for_exposure' attribute yet.
    """
    severity_rules = _import_severity_rules()

    assert hasattr(severity_rules, "severity_for_exposure"), (
        "severity_rules module has no 'severity_for_exposure' attribute. "
        "Define def severity_for_exposure(real_exposure: str) -> str in severity_rules.py."
    )

    assert severity_rules.severity_for_exposure("internet") == "high", (
        "'internet' exposure (declared-forwarded / genuinely internet-facing) "
        "must map to severity 'high'."
    )
    assert severity_rules.severity_for_exposure("lan") == "medium", (
        "'lan' exposure (ufw-open all-interfaces) must map to severity 'medium'."
    )
    assert severity_rules.severity_for_exposure("tailnet") == "low", (
        "'tailnet' exposure (tailnet/docker-subnet-scoped) must map to severity 'low'."
    )
    assert severity_rules.severity_for_exposure("local") == "baseline_ok", (
        "'local' exposure (firewall-blocked-or-loopback) must map to the "
        "existing 'baseline_ok' suppression sentinel, not a new value — "
        "build_analyze_payload already drops findings with status=='baseline_ok'."
    )


def test_rdp_override_is_exposure_conditional():
    """The hardcoded RDP override ('port:tcp/3389@*' -> 'high' in
    _SEVERITY_OVERRIDES) is now EXPOSURE-CONDITIONAL: when
    get_override_severity is called with a 'real_exposure' keyword argument,
    a blocked-exposure RDP listener is NOT forced to 'high', while an
    internet-exposed RDP listener still ranks 'high'.

    This is the core regression this spec fixes (companion to
    test_firewall_blocked_rdp_no_longer_forces_high_severity in
    test_collector.py): before this spec, the override fired
    UNCONDITIONALLY regardless of real network exposure.

    DoD trace: DOD-17 (behavior; RDP override conditionality is part of
    severity_rules's own test coverage) and the companion CORE regression
    DOD-15 in test_collector.py.

    Fails pre-implementation: TypeError — get_override_severity(key) does
    not yet accept a 'real_exposure' keyword argument.
    """
    severity_rules = _import_severity_rules()

    rdp_key = "port:tcp/3389@0.0.0.0"

    blocked_severity = severity_rules.get_override_severity(rdp_key, real_exposure="local")
    assert blocked_severity != "high", (
        "a firewall-blocked-exposure RDP listener (real_exposure='local') must "
        f"NOT be forced to 'high' severity; got {blocked_severity!r}. The "
        "'port:tcp/3389@*' override must be exposure-conditional, not an "
        "unconditional 'high'."
    )

    internet_severity = severity_rules.get_override_severity(rdp_key, real_exposure="internet")
    assert internet_severity == "high", (
        "an internet-exposed RDP listener (real_exposure='internet') must still "
        f"rank 'high' — got {internet_severity!r}."
    )

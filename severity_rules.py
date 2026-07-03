"""
severity_rules.py — Deterministic severity overrides for known artifact classes.

Exposes get_override_severity(key: str, real_exposure: str | None = None) -> str | None
and severity_for_exposure(real_exposure: str) -> str.

Returns a fixed severity string for known artifact classes so that LLM
coin-flip variance cannot affect findings for well-understood artifacts.
Applied by _analyze_job in daemon.py AFTER the LLM call, before storing.

Design constraints:
- No dependency on classify.py (that module is the SSOT for AI-activity
  classification; this module is the SSOT for port/artifact severity).
- Keys use the canonical form produced by _artifact_dedup_key in daemon.py.
- Patterns are matched via fnmatch glob syntax (e.g. 'port:tcp/3389@*').

Spec #295 A3 (Firewall- & UDP-aware exposure ranking) makes the RDP override
EXPOSURE-CONDITIONAL: before this spec, 'port:tcp/3389@*' fired unconditional
'high' regardless of whether the listener was actually reachable off-host —
rating a firewall-blocked RDP listener identically to a genuinely open one.
Callers that can supply a collector.classify_exposure() result now get that
real exposure consulted instead. Omitting real_exposure preserves the
original unconditional behavior (backward compatible).
"""

import fnmatch

# ---------------------------------------------------------------------------
# Severity override table — (glob_pattern, severity_string)
#
# Patterns use the canonical artifact key format:
#   "port:<proto>/<port>@<ip>"           — local port_map_collector artifact
#   "port:<host>:<proto>/<port>@<ip>"    — remote artifact
#
# All-interfaces IP is always normalized to 0.0.0.0 in the key by
# _normalize_port_key, so patterns can assume 0.0.0.0 for all-interface cases.
# ---------------------------------------------------------------------------
_SEVERITY_OVERRIDES: list[tuple[str, str]] = [
    # RDP (port 3389) on any interface on the local host — high severity
    ("port:tcp/3389@*", "high"),
    # RDP on any remote host — high severity (pattern: port:<host>:tcp/3389@<ip>)
    ("port:*:tcp/3389@*", "high"),
]

# Spec #295 A3 — patterns whose static severity above is a fallback ceiling
# only; when a caller supplies real_exposure, these patterns are resolved
# via severity_for_exposure(real_exposure) instead of the static value, so
# a firewall-blocked RDP listener (real_exposure='local') is no longer
# forced to 'high'. This is the core regression this spec fixes.
_EXPOSURE_CONDITIONAL_PATTERNS: frozenset[str] = frozenset({
    "port:tcp/3389@*",
    "port:*:tcp/3389@*",
})

# Spec #295 A3 — real_exposure tier -> severity string. 'local' maps to the
# existing 'baseline_ok' suppression sentinel (build_analyze_payload already
# drops findings with status=='baseline_ok'); unrecognized tiers fall back
# to 'low' (never silently 'high').
_EXPOSURE_SEVERITY: dict[str, str] = {
    "internet": "high",
    "lan": "medium",
    "tailnet": "low",
    "local": "baseline_ok",
}


def severity_for_exposure(real_exposure: str) -> str:
    """Map a Spec #295 real_exposure tier to its severity string.

    Pinned tiers (spec #295 §3 A3):
      'internet' -> 'high'         declared-forwarded / genuinely internet-facing
      'lan'      -> 'medium'       ufw-open all-interfaces
      'tailnet'  -> 'low'          tailnet/docker-subnet-scoped
      'local'    -> 'baseline_ok'  firewall-blocked-or-loopback (suppressed)

    Args:
        real_exposure: one of 'internet', 'lan', 'tailnet', 'local'
            (collector.classify_exposure()'s return value).

    Returns:
        A severity string. Unrecognized tiers fall back to 'low'.
    """
    return _EXPOSURE_SEVERITY.get(real_exposure, "low")


def get_override_severity(key: str, real_exposure: str | None = None) -> str | None:
    """Return a fixed severity for a known artifact key, or None.

    Matches the artifact dedup key produced by _artifact_dedup_key against
    the _SEVERITY_OVERRIDES table using fnmatch glob patterns.  The first
    matching pattern wins (order matters).

    Args:
        key: the artifact dedup key (e.g. "port:tcp/3389@0.0.0.0" or
             "port:winhost:tcp/3389@0.0.0.0")
        real_exposure: optional Spec #295 exposure tier (typically
            collector.classify_exposure()'s return value: 'internet',
            'lan', 'tailnet', or 'local'). When supplied AND the matched
            pattern is exposure-conditional (currently the RDP entries),
            the static table severity is REPLACED by
            severity_for_exposure(real_exposure) instead of being returned
            unconditionally. Omit (or pass None) for the original
            unconditional behavior — fully backward compatible.

    Returns:
        A severity string ('none', 'low', 'medium', 'high', 'critical',
        'baseline_ok'), or None if no override applies for this key.
    """
    for pattern, severity in _SEVERITY_OVERRIDES:
        if fnmatch.fnmatch(key, pattern):
            if real_exposure is not None and pattern in _EXPOSURE_CONDITIONAL_PATTERNS:
                return severity_for_exposure(real_exposure)
            return severity
    return None

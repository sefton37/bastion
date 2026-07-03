"""
severity_rules.py — Deterministic severity overrides for known artifact classes.

Exposes get_override_severity(key: str) -> str | None.

Returns a fixed severity string for known artifact classes so that LLM
coin-flip variance cannot affect findings for well-understood artifacts.
Applied by _analyze_job in daemon.py AFTER the LLM call, before storing.

Design constraints:
- No dependency on classify.py (that module is the SSOT for AI-activity
  classification; this module is the SSOT for port/artifact severity).
- Keys use the canonical form produced by _artifact_dedup_key in daemon.py.
- Patterns are matched via fnmatch glob syntax (e.g. 'port:tcp/3389@*').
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


def get_override_severity(key: str) -> str | None:
    """Return a fixed severity for a known artifact key, or None.

    Matches the artifact dedup key produced by _artifact_dedup_key against
    the _SEVERITY_OVERRIDES table using fnmatch glob patterns.  The first
    matching pattern wins (order matters).

    Args:
        key: the artifact dedup key (e.g. "port:tcp/3389@0.0.0.0" or
             "port:winhost:tcp/3389@0.0.0.0")

    Returns:
        A severity string ('none', 'low', 'medium', 'high', 'critical'),
        or None if no override applies for this key.
    """
    for pattern, severity in _SEVERITY_OVERRIDES:
        if fnmatch.fnmatch(key, pattern):
            return severity
    return None

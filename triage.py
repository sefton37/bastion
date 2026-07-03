#!/usr/bin/env python3
"""
triage.py — Bastion finding triage: immediate vs daily (Spec #287).

Pure, deterministic rubric deciding whether a finding is rare/high-signal
enough to page immediately, or belongs in the existing 07:00 daily digest.

Rubric (Spec #287 Section 3, "Explicit"; rules 3-4 refined per the #287
Gate-3 audit — see "Post-audit amendments" in spec-287.md), in order:
    1. key.startswith("trivy:")                                  -> "daily"   (ALWAYS)
    2. severity == "critical"                                     -> "immediate"
    3. severity == "high" and basis in {OBSERVED, INFERRED}
       and matches_baseline != "yes"                              -> "immediate"
    4. ai: key whose FLAGS segment contains cloud_mcp_egress or
       secrets_path, and matches_baseline != "yes"                -> "immediate"
    5. else                                                        -> "daily"

Trivy is excluded FIRST and unconditionally — Trivy CVE noise is always the
per-image daily rollup, never per-CVE immediate paging, even when a Trivy
finding happens to be "critical" (DOD-2-25c proves this exclusion beats the
critical-severity rule).

Article VII ("the world breathes") governs this module: the immediate tier
must stay genuinely rare. See tests/test_triage.py::test_real_dataset_immediate_count_is_rare
for the executable regression against the real 206+-finding dataset.
"""


def classify_finding_tier(
    key: str,
    severity: str,
    basis: str,
    matches_baseline: str,
) -> str:
    """Classify one finding as "immediate" or "daily".

    Args:
        key:              flagged_artifacts.key for this finding (e.g.
                           "port:tcp/3389@0.0.0.0", "trivy:<image>:<cve>",
                           "ai:<tool>:<target>:<flags>").
        severity:          "critical" | "high" | "medium" | "low" | "none".
        basis:             "OBSERVED" | "SPECULATED" (or other basis strings).
        matches_baseline:  "yes" | "no" | "unknown".

    Returns:
        The literal string "immediate" or "daily".
    """
    # Rule 1 — Trivy is ALWAYS the daily per-image rollup, never immediate.
    if key.startswith("trivy:"):
        return "daily"

    # Rule 2 — any non-Trivy critical finding pages immediately.
    if severity == "critical":
        return "immediate"

    # Rule 3 — high + a direct basis (OBSERVED or INFERRED) + not-matching-baseline
    # (the RDP-shaped rule). SPECULATED stays excluded as too uncertain to page.
    # (#287 audit: OBSERVED-only would silently drop a high, non-baseline,
    # non-Trivy finding whose LLM basis is INFERRED into the 24h daily digest.)
    if severity == "high" and basis in ("OBSERVED", "INFERRED") and matches_baseline != "yes":
        return "immediate"

    # Rule 4 — exfiltration-flagged ai: findings not matching baseline. The
    # active risk flags live ONLY in the final colon-segment of an ai: key
    # (ai:<tool>:<target>:<comma-sorted-flags>, daemon.py:301-304). Match them
    # THERE, never as a loose substring of the whole key — else a benign command
    # whose text merely mentions "secrets_path" (e.g. `grep -rn secrets_path`)
    # would falsely page (#287 audit red-team).
    if key.startswith("ai:") and matches_baseline != "yes":
        flags = key.rsplit(":", 1)[-1].split(",")
        if "cloud_mcp_egress" in flags or "secrets_path" in flags:
            return "immediate"

    # Rule 5 — everything else waits for the daily digest.
    return "daily"

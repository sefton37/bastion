"""
test_triage.py — Finding triage (immediate vs daily) tests for Bastion (Spec #287).

Interface assumed (does not exist yet — TDD red state):
    triage.py :: classify_finding_tier(key: str, severity: str, basis: str,
                                        matches_baseline: str) -> str
        Returns the literal string "immediate" or "daily".

Rubric under test (Spec #287 Section 3, "Explicit"):
    1. key.startswith("trivy:")                                  -> "daily"   (ALWAYS, beats everything else)
    2. severity == "critical"                                     -> "immediate"
    3. severity == "high" and basis == "OBSERVED"
       and matches_baseline != "yes"                              -> "immediate"
    4. ("cloud_mcp_egress" in key or "secrets_path" in key)
       and matches_baseline != "yes"                               -> "immediate"
    5. else                                                        -> "daily"

DoD coverage:
    test_real_dataset_immediate_count_is_rare      -> DOD-2-25
    test_real_grounded_rdp_case_is_immediate        -> DOD-2-25b
    test_real_grounded_trivy_critical_is_daily      -> DOD-2-25c
    (remaining 9 tests)                             -> DOD-2-02 / DOD-2-03 (>=8 collected)

All tests MUST FAIL before triage.py exists (ModuleNotFoundError).
"""

import sqlite3
import sys
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent
BASTION_DB = BASTION_REPO / "bastion.db"
ARCHIVE_DB = BASTION_REPO / "bastion-archive.db"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_triage():
    """Import triage module fresh. Raises ModuleNotFoundError if absent."""
    if "triage" in sys.modules:
        del sys.modules["triage"]
    sys.path.insert(0, str(BASTION_REPO))
    import triage
    return triage


def _read_real_watermark() -> int:
    """Read last_notified_finding_id from the REAL bastion.db, READ-ONLY.

    Defaults to 0 if the key is absent (mirrors digest.py's
    _get_last_digested_id default-to-0 behavior — this watermark key does
    not exist in the live settings table yet at spec time).
    """
    conn = sqlite3.connect(f"file:{BASTION_DB}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key='last_notified_finding_id'"
        ).fetchone()
    finally:
        conn.close()
    return int(row[0]) if row else 0


# ---------------------------------------------------------------------------
# Grounded regression anchors against the REAL 206+-finding dataset
# (DOD-2-25 / DOD-2-25b / DOD-2-25c)
# ---------------------------------------------------------------------------

def test_real_dataset_immediate_count_is_rare():
    """The orchestration filter + real classify over the real archive must be RARE.

    DoD trace: DOD-2-25.
    Applies finding_error IS NULL AND id > last_notified watermark, joins
    flagged_artifacts.finding_id -> key for pillar/flags, classifies every
    surviving row, and asserts the total immediate count stays small
    (<=5; the grounded value at spec time was exactly 1 -- Article VII:
    the world breathes, Bastion must never cry wolf).
    """
    triage = _import_triage()
    watermark = _read_real_watermark()

    conn = sqlite3.connect(f"file:{ARCHIVE_DB}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            """
            SELECT f.id, f.severity, f.basis, f.matches_baseline, fa.key
            FROM findings f
            JOIN flagged_artifacts fa ON fa.finding_id = f.id
            WHERE f.finding_error IS NULL AND f.id > ?
            """,
            (watermark,),
        ).fetchall()
    finally:
        conn.close()

    immediate_ids = [
        row[0]
        for row in rows
        if triage.classify_finding_tier(row[4], row[1], row[2], row[3]) == "immediate"
    ]

    assert len(immediate_ids) <= 5, (
        f"expected <=5 immediate findings in the real dataset (Article VII: "
        f"rare, high-signal only), got {len(immediate_ids)}: {immediate_ids}"
    )


def test_real_grounded_rdp_case_is_immediate():
    """The one real non-Trivy high finding (RDP on all interfaces) must be immediate.

    DoD trace: DOD-2-25b. Grounded tuple from finding id 3779.
    """
    triage = _import_triage()
    result = triage.classify_finding_tier(
        key="port:tcp/3389@0.0.0.0",
        severity="high",
        basis="OBSERVED",
        matches_baseline="no",
    )
    assert result == "immediate"


def test_real_grounded_trivy_critical_is_daily():
    """The one real critical finding is Trivy-sourced -> daily, DESPITE being critical.

    DoD trace: DOD-2-25c. Proves the Trivy exclusion beats the critical-severity rule.
    """
    triage = _import_triage()
    result = triage.classify_finding_tier(
        key="trivy:containrrr/watchtower:CVE-2024-41110",
        severity="critical",
        basis="OBSERVED",
        matches_baseline="no",
    )
    assert result == "daily"


# ---------------------------------------------------------------------------
# Unit tests — every rubric branch
# ---------------------------------------------------------------------------

def test_trivy_key_always_daily_regardless_of_severity():
    """Trivy findings are ALWAYS daily rollup, never immediate/per-CVE — even critical."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "trivy:some/image:CVE-9999-0001", "critical", "OBSERVED", "no"
    ) == "daily"
    assert triage.classify_finding_tier(
        "trivy:some/image:CVE-9999-0002", "high", "OBSERVED", "no"
    ) == "daily"


def test_critical_non_trivy_is_immediate():
    """A critical finding on a non-Trivy artifact is immediate."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/9999@0.0.0.0", "critical", "OBSERVED", "no"
    ) == "immediate"


def test_high_observed_not_baseline_non_trivy_is_immediate():
    """High + OBSERVED + not-baseline + non-Trivy is immediate (the RDP-shaped rule)."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/8080@0.0.0.0", "high", "OBSERVED", "no"
    ) == "immediate"


def test_high_matches_baseline_yes_is_daily():
    """A high finding that matches the known baseline is daily, not immediate."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/8080@0.0.0.0", "high", "OBSERVED", "yes"
    ) == "daily"


def test_high_basis_not_observed_is_daily():
    """A high finding whose basis is not OBSERVED (e.g. SPECULATED) is daily."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/8080@0.0.0.0", "high", "SPECULATED", "no"
    ) == "daily"


def test_ai_key_with_cloud_mcp_egress_flag_not_baseline_is_immediate():
    """An ai: key flagged cloud_mcp_egress, not matching baseline, is immediate

    (exfil branch) even at only medium severity -- proves this branch is
    independent of the severity check.
    """
    triage = _import_triage()
    key = "ai:mcp__claude_ai_Notion__notion-search:some-target:cloud_mcp_egress"
    assert triage.classify_finding_tier(key, "medium", "OBSERVED", "no") == "immediate"


def test_ai_key_with_secrets_path_flag_not_baseline_is_immediate():
    """An ai: key flagged secrets_path, not matching baseline, is immediate (exfil branch)."""
    triage = _import_triage()
    key = "ai:Read:/home/user/.ssh/id_rsa:secrets_path"
    assert triage.classify_finding_tier(key, "medium", "OBSERVED", "no") == "immediate"


def test_ai_exfil_flag_but_matches_baseline_yes_is_daily():
    """Exfil-flagged ai: finding that matches the known baseline is daily, not immediate."""
    triage = _import_triage()
    key = "ai:Read:/home/user/.ssh/id_rsa:secrets_path"
    assert triage.classify_finding_tier(key, "medium", "OBSERVED", "yes") == "daily"


def test_low_or_medium_severity_is_daily():
    """A plain low or medium severity finding (no exfil flags) is always daily."""
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/8080@0.0.0.0", "low", "OBSERVED", "no"
    ) == "daily"
    assert triage.classify_finding_tier(
        "port:tcp/8080@0.0.0.0", "medium", "OBSERVED", "no"
    ) == "daily"


def test_high_inferred_not_baseline_non_trivy_is_immediate():
    """High + INFERRED + not-baseline + non-Trivy is immediate too (#287 audit fix).

    OBSERVED-only would silently route a dangerous high, non-baseline finding
    whose LLM basis is INFERRED into the 24h daily digest. SPECULATED (below)
    stays excluded as too uncertain.
    """
    triage = _import_triage()
    assert triage.classify_finding_tier(
        "port:tcp/22@0.0.0.0", "high", "INFERRED", "no"
    ) == "immediate"


def test_ai_key_substring_mention_of_flag_is_not_immediate():
    """A benign command whose TEXT merely mentions a flag name must NOT page.

    #287 audit red-team: the exfil branch must match the key's flags SEGMENT
    (ai:<tool>:<target>:<flags>), not substring the whole key. This key has an
    empty flags segment (no active risk flags), so it is daily despite the
    literal string "secrets_path" appearing in the target_value.
    """
    triage = _import_triage()
    key = "ai:Bash:grep -rn secrets_path config.py:"
    assert triage.classify_finding_tier(key, "medium", "OBSERVED", "no") == "daily"

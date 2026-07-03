#!/usr/bin/env python3
"""
neutralize_mis_stapled_findings.py — one-time, idempotent neutralization of
the 6 mis-stapled fabricated findings (Spec #296; issue #418).

Before the observation-grounding gate (analyzer.py's _observation_grounded /
_extract_observation_artifacts) landed, the analyzer could staple a
fabricated "tcp/3389 (RDP) is listening on 0.0.0.0" observation onto an
unrelated ai_activity/curl event: the EVIDENCE text happened to overlap
rendered_facts (so the existing evidence_grounded check passed and did not
neutralize), while the OBSERVATION separately named an artifact (the RDP
port) absent from both the evidence and the facts. Six findings — one HIGH
(id 3894), one medium (3871), and four low (3874, 3876, 3907, 3852) — were
verified still `basis=OBSERVED` (never auto-neutralized) as of Spec #296 §4.

This script UPDATES ONLY the 6 targeted findings rows: severity -> 'none',
basis -> 'SPECULATED', confidence -> 0.0, matches_baseline -> 'unknown',
recommendation -> 'needs human review', and observation replaced with text
containing 'neutralized'. It does NOT DELETE any findings row — the
historical record survives (same invariant as prune_outage_findings.py: "It
does NOT touch: any findings row").

Idempotent: re-running after the 6 rows are already neutralized re-applies
the same values (matches 6 rows again, is a no-op in effect), safe to run
more than once.

Usage:
    python3 scripts/neutralize_mis_stapled_findings.py --archive-db /path/to/bastion-archive.db
"""

import argparse
import sqlite3
import sys
from pathlib import Path

# The 6 verified-live mis-stapled/fabricated finding ids (Spec #296 §4
# grounding, confirmed via direct query against bastion-archive.db,
# 2026-07-03 — all 6 still basis=OBSERVED, never neutralized by the
# existing evidence_grounded check).
_MIS_STAPLED_FINDING_IDS = (3894, 3871, 3874, 3876, 3907, 3852)

_NEUTRALIZED_OBSERVATION = (
    "Ungrounded analyzer output neutralized — the model's observation named "
    "an artifact absent from the evidence/facts (evidence-or-silence)."
)


def neutralize_mis_stapled_findings(archive_db: Path) -> int:
    """UPDATE the 6 mis-stapled findings rows to a neutralized, non-actionable state.

    Args:
        archive_db: path to bastion-archive.db

    Returns:
        Number of findings rows updated.
    """
    conn = sqlite3.connect(str(archive_db))
    conn.execute("PRAGMA journal_mode=WAL")
    placeholders = ",".join("?" for _ in _MIS_STAPLED_FINDING_IDS)
    cur = conn.execute(
        f"""
        UPDATE findings
        SET severity = 'none',
            basis = 'SPECULATED',
            confidence = 0.0,
            matches_baseline = 'unknown',
            recommendation = 'needs human review',
            observation = ?
        WHERE id IN ({placeholders})
        """,
        (_NEUTRALIZED_OBSERVATION, *_MIS_STAPLED_FINDING_IDS),
    )
    updated = cur.rowcount
    conn.commit()
    conn.close()
    return updated


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive-db",
        required=True,
        help="Path to bastion-archive.db",
    )
    args = parser.parse_args()

    archive_db = Path(args.archive_db)
    if not archive_db.exists():
        print(f"ERROR: archive DB not found: {archive_db}", file=sys.stderr)
        return 1

    updated = neutralize_mis_stapled_findings(archive_db)
    print(
        f"neutralize_mis_stapled_findings: updated {updated} findings row(s) "
        f"for finding_ids {_MIS_STAPLED_FINDING_IDS} in {archive_db}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

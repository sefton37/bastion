#!/usr/bin/env python3
"""
prune_outage_findings.py — one-time, idempotent prune of the outage-poisoned
flagged_artifacts dedup locks (Spec #286, part 1b-v; issue #404).

Bastion's Ollama/GPU outage produced 8 poisoned findings (ids 3881-3888,
finding_error = "Ollama unreachable: HTTP Error 500: Internal Server Error").
Before the daemon.py/analyzer.py resilience fix landed, these artifacts were
ALSO recorded in flagged_artifacts (the unconditional-INSERT bug), which
permanently deduped them away — the same port/artifact would never be
re-analyzed again, even after Ollama recovered.

This script DELETES ONLY the flagged_artifacts rows whose finding_id is one
of the 8 poisoned ids, freeing their dedup lock so those artifacts look "new"
again and get re-analyzed on the next _analyze_job cycle. It does NOT touch:
  - any findings row (the historical record of the outage must survive —
    DOD-1-18)
  - any OTHER flagged_artifacts row (DOD-1-17b guards this explicitly)

Idempotent: re-running after the 8 rows are already gone is a no-op DELETE
(matches zero rows), safe to run more than once.

Usage:
    python3 scripts/prune_outage_findings.py --archive-db /path/to/bastion-archive.db
"""

import argparse
import sqlite3
import sys
from pathlib import Path

# The 8 outage-poisoned finding ids (Spec #286 grounding, confirmed at spec
# time via `findings.finding_error IS NOT NULL` — all 8, not the kickoff
# prompt's rough "~3881-3885" estimate).
_POISONED_FINDING_IDS = (3881, 3882, 3883, 3884, 3885, 3886, 3887, 3888)


def prune_outage_findings(archive_db: Path) -> int:
    """Delete flagged_artifacts rows for the 8 poisoned finding ids.

    Args:
        archive_db: path to bastion-archive.db

    Returns:
        Number of flagged_artifacts rows deleted.
    """
    conn = sqlite3.connect(str(archive_db))
    conn.execute("PRAGMA journal_mode=WAL")
    placeholders = ",".join("?" for _ in _POISONED_FINDING_IDS)
    cur = conn.execute(
        f"DELETE FROM flagged_artifacts WHERE finding_id IN ({placeholders})",
        _POISONED_FINDING_IDS,
    )
    deleted = cur.rowcount
    conn.commit()
    conn.close()
    return deleted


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

    deleted = prune_outage_findings(archive_db)
    print(
        f"prune_outage_findings: deleted {deleted} flagged_artifacts row(s) "
        f"for finding_ids {_POISONED_FINDING_IDS} in {archive_db}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

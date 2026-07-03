#!/usr/bin/env python3
"""
issue_filer.py — Auto-file confirmed Bastion findings as product-DB issues
(Spec #268 WS3).

Queries flagged_artifacts joined with findings for actionable findings
(severity >= "medium", matches_baseline != "yes") that do not yet have a
product-DB issue (issue_id IS NULL on flagged_artifacts).

For each qualifying finding, inserts a Backlog issue under epic #30 in
product.db via direct SQLite only (no shell exec of any kind).

Writes the new issues.id back to flagged_artifacts.issue_id so one artifact
can never generate more than one issue across multiple runs (idempotent).

Schema migration: ALTER TABLE flagged_artifacts ADD COLUMN issue_id INTEGER.
Applied at startup, idempotent (catches OperationalError if already present).

Usage:
    .venv/bin/python3 issue_filer.py             # file qualifying findings
    .venv/bin/python3 issue_filer.py --dry-run   # print without writing
"""

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths — env-overridable via BASTION_BASE_DIR (used in tests)
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

PRODUCT_DB = Path(
    os.environ.get(
        "PRODUCT_DB_PATH",
        str(Path.home() / "talking-rock" / "product" / "db" / "product.db"),
    )
)

# Severity ordering (higher = more actionable)
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "none": 0,
}

# File findings at or above this severity (spec: severity >= "medium")
_SEVERITY_THRESHOLD = 2  # medium

# Epic #30 = Bastion (spec requirement: all auto-filed issues go under epic 30)
_BASTION_EPIC_ID = 30


# ---------------------------------------------------------------------------
# Schema migration — idempotent
# ---------------------------------------------------------------------------

def _apply_schema_migration(archive_db: Path) -> None:
    """Add issue_id column to flagged_artifacts if not already present.

    Idempotent: catches OperationalError from SQLite's 'duplicate column name'
    when the ALTER TABLE has already been applied on this database.
    """
    conn = sqlite3.connect(str(archive_db))
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        conn.execute(
            "ALTER TABLE flagged_artifacts ADD COLUMN issue_id INTEGER"
        )
        conn.commit()
    except sqlite3.OperationalError as exc:
        # SQLite raises "duplicate column name: issue_id" if already present
        if "duplicate column" not in str(exc).lower():
            conn.close()
            raise
    conn.close()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _query_actionable_findings(archive_db: Path) -> list[dict]:
    """Query all actionable findings with their issue_id status.

    Returns findings at severity >= medium that are not baseline-benign,
    regardless of whether they already have an issue_id. Includes issue_id
    so the caller can distinguish 'would file' from 'already filed'.
    """
    conn = sqlite3.connect(str(archive_db))
    rows = conn.execute(
        """
        SELECT fa.key,
               fa.issue_id,
               f.id   AS finding_id,
               f.observation,
               f.severity,
               f.matches_baseline,
               f.recommendation
        FROM flagged_artifacts fa
        JOIN findings f ON f.id = fa.finding_id
        WHERE f.matches_baseline != 'yes'
        ORDER BY f.id ASC
        """
    ).fetchall()
    conn.close()

    results = []
    for row in rows:
        sev = row[4] or "none"
        if _SEVERITY_RANK.get(sev, 0) >= _SEVERITY_THRESHOLD:
            results.append(
                {
                    "key": row[0],
                    "issue_id": row[1],
                    "finding_id": row[2],
                    "observation": row[3],
                    "severity": sev,
                    "matches_baseline": row[5],
                    "recommendation": row[6] or "",
                }
            )
    return results


def _truncate(text: str, max_len: int) -> str:
    """Truncate text to max_len characters, adding '…' if truncated."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def file_finding_as_issue(
    dry_run: bool = False,
    archive_db: Path | None = None,
    product_db: Path | None = None,
) -> int:
    """File actionable findings as Backlog issues under epic #30 in product.db.

    Dedup: one artifact = one issue. The issue_id written back to
    flagged_artifacts prevents re-filing on subsequent runs. The
    INSERT OR IGNORE guard (below) adds a second safety layer when the
    flagged_artifact row may have been created by a concurrent writer.

    Args:
        dry_run:     If True, print what would be filed without writing.
        archive_db:  Override path to bastion-archive.db (for testing).
        product_db:  Override path to product.db (for testing).

    Returns:
        Number of issues filed (0 in dry-run mode).
    """
    adb = archive_db or ARCHIVE_DB
    pdb = product_db or PRODUCT_DB

    # Apply schema migration (idempotent) before any query
    _apply_schema_migration(adb)

    findings = _query_actionable_findings(adb)

    if not findings:
        print("no actionable findings above severity threshold — nothing to file.")
        return 0

    to_file = [f for f in findings if f["issue_id"] is None]
    already_filed = [f for f in findings if f["issue_id"] is not None]

    for f in already_filed:
        print(
            f"already filed: [{f['severity'].upper()}] {_truncate(f['observation'] or '', 80)}"
            f"  (issue #{f['issue_id']}, artifact {f['key']})"
        )

    if not to_file:
        print("All actionable findings already filed — nothing new to file.")
        return 0

    if dry_run:
        for f in to_file:
            print(
                f"would file: [{f['severity'].upper()}] {_truncate(f['observation'] or '', 80)}"
                f"  (artifact {f['key']})"
            )
        return 0

    # File each qualifying finding as a Backlog issue under epic_id=30
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    filed_count = 0

    arc_conn = sqlite3.connect(str(adb))
    arc_conn.execute("PRAGMA journal_mode=WAL")

    prod_conn = sqlite3.connect(str(pdb))
    prod_conn.execute("PRAGMA journal_mode=WAL")

    for f in to_file:
        obs = (f.get("observation") or "").strip()
        rec = (f.get("recommendation") or "").strip()
        key = f.get("key") or ""
        sev = f.get("severity") or "none"

        issue_name = _truncate(
            f"[Bastion] [{sev.upper()}] {obs}" if obs else f"[Bastion] {key}",
            200,
        )
        notes = (
            f"Auto-filed by Bastion issue_filer.py on {now_ts}\n"
            f"Artifact : {key}\n"
            f"Severity : {sev}\n"
            f"Finding  : {obs}\n"
            f"Action   : {rec}\n"
        )

        # Insert issue into product.db under epic_id=30 (Bastion epic)
        cursor = prod_conn.execute(
            """
            INSERT INTO issues(name, status, priority, type, epic_id, notes, created_at, updated_at)
            VALUES (?, 'Backlog', 'Medium', 'Feature', ?, ?, datetime('now'), datetime('now'))
            """,
            (issue_name, _BASTION_EPIC_ID, notes),
        )
        new_issue_id = cursor.lastrowid
        prod_conn.commit()

        # Write issue_id back to flagged_artifacts (dedup guard — prevents re-filing).
        # INSERT OR IGNORE is a no-op if the key somehow doesn't exist (safety net).
        arc_conn.execute(
            "INSERT OR IGNORE INTO flagged_artifacts(key, first_seen, last_seen)"
            " VALUES(?, datetime('now'), datetime('now'))",
            (key,),
        )
        arc_conn.execute(
            "UPDATE flagged_artifacts SET issue_id=? WHERE key=? AND issue_id IS NULL",
            (new_issue_id, key),
        )
        arc_conn.commit()

        print(
            f"filed: issue #{new_issue_id} — [{sev.upper()}] "
            f"{_truncate(obs, 80)}  (artifact {key})"
        )
        filed_count += 1

    prod_conn.close()
    arc_conn.close()

    print(f"Done: {filed_count} issue(s) filed under epic #{_BASTION_EPIC_ID}.")
    return filed_count


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bastion auto-file actionable findings as product-DB issues (Spec #268 WS3)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print what would be filed without writing to product.db or flagged_artifacts.",
    )
    args = parser.parse_args()
    file_finding_as_issue(dry_run=args.dry_run)


if __name__ == "__main__":
    main()

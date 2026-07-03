#!/usr/bin/env python3
"""
digest.py — Bastion daily findings digest email (Spec #268 WS2).

Queries net-new findings since the last digest watermark, deduplicates by
flagged_artifacts.key, sorts by severity DESC, formats a plain-text summary,
and sends via sendmail -t (loopback postfix relay only — Constitution Art. X).

Watermark (last_digested_finding_id) is stored in bastion.db settings table.
Advances after each successful send. --dry-run never advances the watermark.

Usage:
    .venv/bin/python3 digest.py             # send digest if new findings exist
    .venv/bin/python3 digest.py --dry-run   # print without sending or advancing

Constitution compliance (Spec #268 Section 4): pipes to sendmail only.
Direct SMTP or HTTP egress is prohibited — Article X forbids cloud intelligence.
"""

import argparse
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import mailer
import render_email
import triage

# ---------------------------------------------------------------------------
# Paths — env-overridable via BASTION_BASE_DIR (used in tests)
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
BASTION_DB = BASE_DIR / "bastion.db"
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

RECIPIENT = os.environ.get("BASTION_DIGEST_RECIPIENT", "")
SENDER = os.environ.get("BASTION_DIGEST_SENDER", "bastion@localhost")

# Severity rank for sort (higher = more severe)
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "none": 0,
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_last_digested_id(bastion_db: Path) -> int:
    """Read last_digested_finding_id from bastion.db settings. Defaults to 0."""
    try:
        conn = sqlite3.connect(str(bastion_db))
        row = conn.execute(
            "SELECT value FROM settings WHERE key='last_digested_finding_id'"
        ).fetchone()
        conn.close()
        return int(row[0]) if row else 0
    except Exception:
        return 0


def _set_last_digested_id(bastion_db: Path, finding_id: int) -> None:
    """Advance last_digested_finding_id watermark in bastion.db settings."""
    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_digested_finding_id', ?)",
        (str(finding_id),),
    )
    conn.commit()
    conn.close()


def _get_last_notified_id(bastion_db: Path) -> int:
    """Read last_notified_finding_id from bastion.db settings. Defaults to 0.

    Raw read only -- digest.py does NOT import notify.py (avoids coupling to
    its symbol names / deploy ordering; Spec #287 defense-in-depth). Used
    solely to recompute, at digest time, whether a finding already went out
    via the immediate channel (see the already-flagged recompute in
    send_digest below).
    """
    try:
        conn = sqlite3.connect(str(bastion_db))
        row = conn.execute(
            "SELECT value FROM settings WHERE key='last_notified_finding_id'"
        ).fetchone()
        conn.close()
        return int(row[0]) if row else 0
    except Exception:
        return 0


def _query_new_findings(archive_db: Path, since_id: int) -> list[dict]:
    """Query net-new findings (id > since_id), deduped by flagged_artifacts.key.

    Joins findings with flagged_artifacts to get the dedup key. Groups by key
    to guarantee at most one row per artifact even if the schema somehow
    accumulated duplicates.

    Returns list of dicts: id, key, observation, severity, matches_baseline,
    recommendation, created_at, basis. (basis added Spec #287 -- needed to
    recompute triage.classify_finding_tier at digest time.)
    """
    conn = sqlite3.connect(str(archive_db))
    rows = conn.execute(
        """
        SELECT fa.key,
               f.id,
               f.observation,
               f.severity,
               f.matches_baseline,
               f.recommendation,
               f.created_at,
               f.basis
        FROM findings f
        JOIN flagged_artifacts fa ON fa.finding_id = f.id
        WHERE f.id > ?
        GROUP BY fa.key
        ORDER BY f.id ASC
        """,
        (since_id,),
    ).fetchall()
    conn.close()

    return [
        {
            "key": row[0],
            "id": row[1],
            "observation": row[2],
            "severity": row[3],
            "matches_baseline": row[4],
            "recommendation": row[5],
            "created_at": row[6],
            "basis": row[7],
        }
        for row in rows
    ]


def _group_trivy_by_image(findings: list[dict]) -> list[str]:
    """Collapse many trivy:<image>:<cve> findings for one image into ONE line.

    Trivy is ALWAYS the daily per-image rollup, never per-CVE (Spec #287) --
    this produces one "N new fixable HIGH/CRITICAL CVEs on <image>" summary
    line per distinct image. Non-Trivy findings in the input are ignored
    (the rest of the digest pipeline renders those individually, as before).
    """
    by_image: dict[str, int] = {}
    for f in findings:
        key = f.get("key") or ""
        if not key.startswith("trivy:"):
            continue
        rest = key[len("trivy:"):]
        image, _, _cve_id = rest.rpartition(":")
        image = image or rest
        by_image[image] = by_image.get(image, 0) + 1

    return [
        f"{count} new fixable HIGH/CRITICAL CVEs on {image}"
        for image, count in by_image.items()
    ]


def _sort_by_severity(findings: list[dict]) -> list[dict]:
    """Sort findings by severity DESC (critical first, none last)."""
    return sorted(
        findings,
        key=lambda f: _SEVERITY_RANK.get(f.get("severity") or "none", 0),
        reverse=True,
    )


def _severity_summary(findings: list[dict]) -> str:
    """Return a human-readable severity tally, e.g. '2 high, 1 medium'."""
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity") or "none"
        counts[sev] = counts.get(sev, 0) + 1
    return ", ".join(
        f"{v} {k}"
        for k, v in sorted(
            counts.items(),
            key=lambda x: _SEVERITY_RANK.get(x[0], 0),
            reverse=True,
        )
    )


def _format_digest_body(findings: list[dict], since_id: int) -> str:
    """Format the plain-text digest body (Article VII: readable at 3am)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = f"{len(findings)} new finding(s): {_severity_summary(findings)}"

    lines = [
        f"Bastion Daily Security Digest — {now}",
        f"Net-new findings since finding id={since_id}",
        summary,
        "",
        "=" * 60,
        "",
    ]

    for f in findings:
        sev = (f.get("severity") or "none").upper()
        obs = (f.get("observation") or "").strip()
        key = f.get("key") or ""
        rec = (f.get("recommendation") or "").strip()
        baseline = f.get("matches_baseline") or "unknown"

        lines.append(f"[{sev}] {obs}")
        lines.append(f"  Artifact : {key}")
        if baseline == "yes":
            lines.append("  Baseline : known-benign")
        if rec:
            lines.append(f"  Action   : {rec}")
        lines.append("")

    lines += [
        "--",
        "Bastion — local-first security intelligence for this host",
        "Never phone home. Constitution-bound. Advise only.",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def send_digest(
    dry_run: bool = False,
    bastion_db: Path | None = None,
    archive_db: Path | None = None,
) -> None:
    """Query net-new findings and send (or print) the daily digest email.

    Args:
        dry_run:     If True, print what would be sent without calling sendmail
                     and without advancing the last_digested_finding_id watermark.
        bastion_db:  Override path to bastion.db (for testing).
        archive_db:  Override path to bastion-archive.db (for testing).

    Severity sort order: critical > high > medium > low > none.
    Deduplication: one finding per flagged_artifacts.key.
    Watermark: last_digested_finding_id in bastion.db settings.
    Mail relay: sendmail -t piped stdin only (Constitution Art. X compliant).
    """
    bdb = bastion_db or BASTION_DB
    adb = archive_db or ARCHIVE_DB

    since_id = _get_last_digested_id(bdb)
    findings = _sort_by_severity(_query_new_findings(adb, since_id))

    if not findings:
        print(f"No new findings since id={since_id} — digest not sent.")
        return

    max_id = max(f["id"] for f in findings)
    # Plain body: UNCHANGED, byte-for-byte the existing _format_digest_body
    # output (Spec #287 explicit requirement — this remains the MIME
    # text/plain alternative part exactly as before).
    body = _format_digest_body(findings, since_id)
    subject = mailer.daily_subject(
        datetime.now(timezone.utc).strftime("%Y-%m-%d"), len(findings)
    )

    # Recompute each finding's tier against the last_notified_finding_id
    # watermark AT digest time (Spec #287): a finding that classifies
    # "immediate" AND has already been swept past by notify.py's watermark
    # still appears in this rollup, but is annotated "already flagged"
    # rather than silently duplicated or silently dropped.
    last_notified = _get_last_notified_id(bdb)
    already_flagged_ids: set[int] = set()
    non_trivy: list[dict] = []
    trivy: list[dict] = []
    for f in findings:
        key = f.get("key") or ""
        if key.startswith("trivy:"):
            trivy.append(f)
            continue
        tier = triage.classify_finding_tier(
            key,
            f.get("severity") or "none",
            f.get("basis") or "OBSERVED",
            f.get("matches_baseline") or "unknown",
        )
        if tier == "immediate" and f["id"] <= last_notified:
            already_flagged_ids.add(f["id"])
        non_trivy.append(f)

    # Build the HTML render list: non-Trivy findings individually (annotated
    # already_flagged where applicable), Trivy findings collapsed to one
    # summary line per image (DOD-2-10 — never one line per CVE).
    render_findings: list[dict] = []
    for f in non_trivy:
        rf = dict(f)
        rf["already_flagged"] = f["id"] in already_flagged_ids
        render_findings.append(rf)
    for line in _group_trivy_by_image(trivy):
        render_findings.append(
            {
                "key": "trivy:grouped",
                "id": None,
                "observation": line,
                "severity": "high",
                "matches_baseline": "no",
                "recommendation": "",
                "already_flagged": False,
            }
        )

    html, _plain_unused = render_email.render_finding_email(
        render_findings, tier="daily"
    )

    if dry_run:
        print("=== DRY RUN — would send digest email ===")
        print(f"To      : {RECIPIENT}")
        print(f"Subject : {subject}")
        print(f"--- body ({len(findings)} new finding(s) since id={since_id}) ---")
        print(body)
        for finding_id in sorted(already_flagged_ids):
            obs = next(
                (f.get("observation", "") for f in findings if f["id"] == finding_id),
                "",
            )
            print(
                f"NOTE: finding id={finding_id} already flagged "
                f"(sent via immediate alert) — {obs}"
            )
        return

    # Send via the shared mailer helper (loopback postfix relay, Art. X —
    # never direct SMTP/HTTP egress).
    proc = mailer.send_mime_email(
        to=RECIPIENT,
        sender=SENDER,
        subject=subject,
        plain_body=body,
        html_body=html,
        reply_to=mailer.REPLY_TO,
    )
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", errors="replace")
        print(f"ERROR: sendmail exited {proc.returncode}: {msg}", file=sys.stderr)
        sys.exit(1)

    _set_last_digested_id(bdb, max_id)
    print(
        f"Digest sent: {len(findings)} new finding(s) — "
        f"watermark advanced to id={max_id}."
    )
    for finding_id in sorted(already_flagged_ids):
        print(f"NOTE: finding id={finding_id} already flagged (sent via immediate alert)")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bastion daily findings digest emailer (Spec #268 WS2)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print digest without sending email or advancing watermark.",
    )
    args = parser.parse_args()
    send_digest(dry_run=args.dry_run)


if __name__ == "__main__":
    main()

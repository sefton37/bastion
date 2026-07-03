#!/usr/bin/env python3
"""
notify.py — Bastion immediate-alert orchestration (Spec #287).

Runs every ~3 minutes (bastion-notify.timer) alongside the existing 07:00
daily digest (digest.py). Applies `finding_error IS NULL AND id >
last_notified_finding_id` BEFORE calling triage.classify_finding_tier, so
poisoned/errored findings and already-processed findings never reach
classification twice. Collects the "immediate" subset and sends ONE
consolidated alert email via the shared mailer.py helper (exposed as the
module attribute `mailer` so tests can patch `notify.mailer.send_mime_email`)
-- never one email per finding (Article VII: the world breathes, Bastion
must never cry wolf).

Watermark (last_notified_finding_id) is stored in bastion.db settings,
mirroring digest.py's last_digested_finding_id pattern exactly. It advances
to the max id among ALL processed candidates (immediate + daily) but ONLY
after a real, successful send. --dry-run never sends and never advances
the watermark (mirrors digest.py:232-238's contract).

Usage:
    .venv/bin/python3 notify.py                    # send immediate alert if warranted
    .venv/bin/python3 notify.py --dry-run          # print without sending or advancing
    .venv/bin/python3 notify.py --render-sample DIR
        # render one daily-tier and one immediate-tier sample email to
        # DIR/daily.html + DIR/immediate.html for human visual review
        # (DOD-2-26). Synthetic data only -- never touches the real
        # databases, never sends mail, never advances any watermark.

Constitution compliance: sends only via mailer.send_mime_email's sendmail -t
loopback relay (Constitution Art. X). Direct SMTP or HTTP egress is
prohibited.
"""

import argparse
import os
import sqlite3
import sys
from pathlib import Path

import mailer
import render_email
import triage

# ---------------------------------------------------------------------------
# Paths — env-overridable via BASTION_BASE_DIR (used in tests), mirrors
# digest.py's own pattern exactly.
# ---------------------------------------------------------------------------
BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
BASTION_DB = BASE_DIR / "bastion.db"
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"

RECIPIENT = os.environ.get("BASTION_DIGEST_RECIPIENT", "")
SENDER = os.environ.get("BASTION_DIGEST_SENDER", "bastion@localhost")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_last_notified_id(bastion_db: Path) -> int:
    """Read last_notified_finding_id from bastion.db settings. Defaults to 0.

    Mirrors digest.py:52 _get_last_digested_id exactly.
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


def _set_last_notified_id(bastion_db: Path, finding_id: int) -> None:
    """Advance last_notified_finding_id watermark in bastion.db settings.

    Mirrors digest.py:65 _set_last_digested_id exactly (raw INSERT OR
    REPLACE — no set_setting() helper exists in db.py).
    """
    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_notified_finding_id', ?)",
        (str(finding_id),),
    )
    conn.commit()
    conn.close()


def _query_candidate_findings(archive_db: Path, since_id: int) -> list[dict]:
    """Query candidate findings for immediate triage.

    `finding_error IS NULL AND id > since_id` is applied BEFORE
    classification (Spec #287 defense-in-depth — errored/poisoned findings
    never reach triage.classify_finding_tier). Joins flagged_artifacts for
    the dedup key (pillar/flags parsing, per daemon.py:258-335).

    Returns list of dicts: id, key, observation, severity, basis,
    matches_baseline, recommendation, created_at.
    """
    conn = sqlite3.connect(str(archive_db))
    rows = conn.execute(
        """
        SELECT f.id,
               fa.key,
               f.observation,
               f.severity,
               f.basis,
               f.matches_baseline,
               f.recommendation,
               f.created_at
        FROM findings f
        JOIN flagged_artifacts fa ON fa.finding_id = f.id
        WHERE f.finding_error IS NULL AND f.id > ?
        ORDER BY f.id ASC
        """,
        (since_id,),
    ).fetchall()
    conn.close()

    return [
        {
            "id": row[0],
            "key": row[1],
            "observation": row[2],
            "severity": row[3],
            "basis": row[4],
            "matches_baseline": row[5],
            "recommendation": row[6],
            "created_at": row[7],
        }
        for row in rows
    ]


def _build_summary(immediate: list[dict]) -> str:
    """Build a short, sentence-case summary for the immediate subject line."""
    if not immediate:
        return ""
    first_obs = (immediate[0].get("observation") or "").strip()
    summary = first_obs[:80] + ("..." if len(first_obs) > 80 else "")
    if len(immediate) > 1:
        summary += f" (+{len(immediate) - 1} more)"
    return summary


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def send_notifications(
    dry_run: bool = False,
    bastion_db: Path | None = None,
    archive_db: Path | None = None,
) -> None:
    """Query candidate findings, classify, and send (or print) an immediate alert.

    Args:
        dry_run:     If True, print what would be sent without calling
                     mailer.send_mime_email and without advancing the
                     last_notified_finding_id watermark.
        bastion_db:  Override path to bastion.db (for testing).
        archive_db:  Override path to bastion-archive.db (for testing).

    Only findings with finding_error IS NULL and id > last_notified_finding_id
    are ever passed to triage.classify_finding_tier. If ANY classify
    "immediate", ONE consolidated alert email covers all of them -- never
    one email per finding. The watermark advances to the max id among ALL
    processed candidates (immediate + daily), but ONLY after a real,
    successful send.
    """
    bdb = bastion_db or BASTION_DB
    adb = archive_db or ARCHIVE_DB

    since_id = _get_last_notified_id(bdb)
    candidates = _query_candidate_findings(adb, since_id)

    if not candidates:
        print(f"No candidate findings since id={since_id} — nothing to notify.")
        return

    immediate = [
        f
        for f in candidates
        if triage.classify_finding_tier(
            f["key"],
            f["severity"] or "none",
            f["basis"] or "OBSERVED",
            f["matches_baseline"] or "unknown",
        )
        == "immediate"
    ]

    if not immediate:
        print(
            f"{len(candidates)} candidate finding(s) since id={since_id} — "
            f"none classify immediate."
        )
        return

    max_id = max(f["id"] for f in candidates)
    summary = _build_summary(immediate)
    subject = mailer.immediate_subject(summary)
    html, plain = render_email.render_finding_email(immediate, tier="immediate")

    if dry_run:
        print("=== DRY RUN — would send immediate alert ===")
        print(f"To      : {RECIPIENT}")
        print(f"Subject : {subject}")
        print(
            f"--- {len(immediate)} immediate finding(s) of "
            f"{len(candidates)} candidate(s) since id={since_id} ---"
        )
        print(plain)
        return

    # Send via the shared mailer helper (loopback postfix relay, Art. X —
    # never direct SMTP/HTTP egress).
    proc = mailer.send_mime_email(
        to=RECIPIENT,
        sender=SENDER,
        subject=subject,
        plain_body=plain,
        html_body=html,
        reply_to=mailer.REPLY_TO,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")
        print(f"ERROR: sendmail exited {proc.returncode}: {err}", file=sys.stderr)
        sys.exit(1)

    _set_last_notified_id(bdb, max_id)
    print(
        f"Immediate alert sent: {len(immediate)} of {len(candidates)} "
        f"candidate(s) — watermark advanced to id={max_id}."
    )


def _render_sample(out_dir: Path) -> None:
    """Render one daily-tier and one immediate-tier sample email to out_dir.

    Writes out_dir/daily.html and out_dir/immediate.html for human visual
    review (DOD-2-26). Uses synthetic sample data only -- never touches the
    real databases, never sends mail, never advances any watermark.
    """
    sample_daily = [
        {
            "key": "port:tcp/8080@0.0.0.0",
            "id": 1001,
            "observation": "Unexpected port 8080 open on all interfaces.",
            "severity": "medium",
            "matches_baseline": "no",
            "recommendation": "Confirm this service is intentional; restrict to loopback if not.",
            "created_at": "2026-07-03 06:00 UTC",
        },
        {
            "key": "trivy:grouped",
            "id": None,
            "observation": "3 new fixable HIGH/CRITICAL CVEs on containrrr/watchtower",
            "severity": "high",
            "matches_baseline": "no",
            "recommendation": "",
            "created_at": "2026-07-03 06:00 UTC",
        },
        {
            "key": "port:tcp/3389@0.0.0.0",
            "id": 1003,
            "observation": "RDP listener open to all interfaces (0.0.0.0:3389).",
            "severity": "high",
            "matches_baseline": "no",
            "recommendation": "Restrict RDP to VPN/Tailscale only.",
            "created_at": "2026-07-03 06:00 UTC",
            "already_flagged": True,
        },
    ]
    sample_immediate = [
        {
            "key": "port:tcp/3389@0.0.0.0",
            "id": 1003,
            "observation": "RDP listener open to all interfaces (0.0.0.0:3389).",
            "severity": "high",
            "matches_baseline": "no",
            "recommendation": "Restrict RDP to VPN/Tailscale only.",
            "created_at": "2026-07-03 06:00 UTC",
        },
    ]

    out_dir.mkdir(parents=True, exist_ok=True)
    daily_html, _daily_plain = render_email.render_finding_email(sample_daily, tier="daily")
    immediate_html, _immediate_plain = render_email.render_finding_email(
        sample_immediate, tier="immediate"
    )
    (out_dir / "daily.html").write_text(daily_html, encoding="utf-8")
    (out_dir / "immediate.html").write_text(immediate_html, encoding="utf-8")
    print(f"Sample daily.html + immediate.html written to {out_dir}")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bastion immediate finding-alert emailer (Spec #287)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print immediate alert without sending email or advancing watermark.",
    )
    parser.add_argument(
        "--render-sample",
        metavar="DIR",
        nargs="?",
        const="/tmp/bastion-render-sample",
        default=None,
        help="Render sample daily.html + immediate.html to DIR for human "
        "review (DOD-2-26); never sends mail or touches the watermark.",
    )
    args = parser.parse_args()

    if args.render_sample is not None:
        _render_sample(Path(args.render_sample))
        return

    send_notifications(dry_run=args.dry_run)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
mailer.py — Shared MIME/sendmail helper for Bastion (Spec #287).

ONE shared MIMEMultipart('alternative') build + `sendmail -t` call path,
used by BOTH digest.py (daily) and notify.py (immediate) so neither
duplicates MIME/sendmail code (Spec #287's explicit "shared mailer helper"
recommendation).

Reuses digest.py:241-245's transport exactly: pipe the message bytes to
`sendmail -t` on the loopback postfix relay (Constitution Art. X — never
direct SMTP/HTTP egress).

Distinct from Freya/Hermes's outbound mail (adapter.py:1219,1222, subject
literally "Hermes Agent", text/plain-only) via a dedicated Reply-To and
subject formats that never collide with that literal string.
"""

import subprocess
import sys
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

# Reply-To for all Bastion mail (both tiers) — reuses the existing
# digest.py SENDER value so M365 can file Bastion mail separately from
# Freya's "Hermes Agent" subject.
REPLY_TO = "bastion@corellia.local"


def daily_subject(date: str, n_findings: int) -> str:
    """Build the daily-digest subject: "Bastion — {date}, {n} finding(s)".

    Args:
        date:        ISO date string, e.g. "2026-07-03".
        n_findings:  count of new findings in this digest.

    Returns:
        e.g. "Bastion — 2026-07-03, 4 findings" (singular "1 finding" for n=1).
    """
    noun = "finding" if n_findings == 1 else "findings"
    return f"Bastion — {date}, {n_findings} {noun}"


def immediate_subject(summary: str) -> str:
    """Build the immediate-alert subject: "Bastion ALERT — {summary}"."""
    return f"Bastion ALERT — {summary}"


def send_mime_email(
    to: str,
    sender: str,
    subject: str,
    plain_body: str,
    html_body: str,
    reply_to: str = REPLY_TO,
) -> subprocess.CompletedProcess:
    """Build one MIMEMultipart('alternative') message and send via sendmail -t.

    Part order is plain THEN html (email clients render the LAST alternative
    part that they can display, so plain-first/html-last means HTML-capable
    clients show the styled version while plain-only clients fall back
    cleanly — RFC 2046 ordering convention).

    Args:
        to:          Recipient address.
        sender:      From address.
        subject:     Subject line.
        plain_body:  text/plain alternative body.
        html_body:   text/html alternative body.
        reply_to:    Reply-To header value (defaults to REPLY_TO).

    Returns:
        The subprocess.CompletedProcess from the sendmail invocation. Callers
        are responsible for checking .returncode (mirrors digest.py's own
        error-handling contract).

    Constitution compliance: pipes to sendmail -t only (loopback postfix
    relay). Direct SMTP or HTTP egress is prohibited — Article X.
    """
    msg = MIMEMultipart("alternative")
    msg["To"] = to
    msg["From"] = sender
    msg["Subject"] = subject
    msg["Reply-To"] = reply_to

    # Attach plain THEN html — see part-order note above.
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    proc = subprocess.run(
        ["sendmail", "-t"],
        input=msg.as_bytes(),
        capture_output=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")
        print(f"ERROR: sendmail exited {proc.returncode}: {err}", file=sys.stderr)
    return proc

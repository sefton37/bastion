"""
test_mailer.py — Shared MIME/sendmail helper tests for Bastion (Spec #287).

Interface assumed (does not exist yet — TDD red state):
    mailer.py :: REPLY_TO = "bastion@corellia.local"  (module constant)

    mailer.py :: daily_subject(date: str, n_findings: int) -> str
        e.g. "Bastion — 2026-07-03, 4 findings"

    mailer.py :: immediate_subject(summary: str) -> str
        e.g. "Bastion ALERT — RDP listener open on 0.0.0.0:3389"

    mailer.py :: send_mime_email(to: str, sender: str, subject: str,
                                  plain_body: str, html_body: str,
                                  reply_to: str = REPLY_TO) -> subprocess.CompletedProcess
        ONE shared MIMEMultipart('alternative') build + `sendmail -t` call
        path, used by BOTH digest.py (daily) and notify.py (immediate) so
        neither duplicates MIME/sendmail code. Sets Reply-To. Never sends
        real email in tests -- subprocess.run is always patched.

DoD coverage:
    test_daily_subject_format                        -> DOD-2-20
    test_immediate_subject_format                     -> DOD-2-21
    test_reply_to_present_and_distinct_from_hermes     -> DOD-2-22

All tests MUST FAIL before mailer.py exists (ModuleNotFoundError).
"""

import email
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent

_DAILY_SUBJECT_RE = re.compile(r"^Bastion — \d{4}-\d{2}-\d{2}, \d+ findings?$")
_IMMEDIATE_SUBJECT_RE = re.compile(r"^Bastion ALERT — .+$")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_mailer():
    """Import mailer module fresh. Raises ModuleNotFoundError if absent."""
    if "mailer" in sys.modules:
        del sys.modules["mailer"]
    sys.path.insert(0, str(BASTION_REPO))
    import mailer
    return mailer


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_daily_subject_format():
    """Daily subject matches 'Bastion — YYYY-MM-DD, N finding(s)'.

    DoD trace: DOD-2-20.
    """
    mailer = _import_mailer()
    subject = mailer.daily_subject("2026-07-03", 4)
    assert _DAILY_SUBJECT_RE.match(subject), f"daily subject format mismatch: {subject!r}"


def test_immediate_subject_format():
    """Immediate subject matches 'Bastion ALERT — <summary>'.

    DoD trace: DOD-2-21.
    """
    mailer = _import_mailer()
    subject = mailer.immediate_subject("RDP listener open on 0.0.0.0:3389")
    assert _IMMEDIATE_SUBJECT_RE.match(subject), f"immediate subject format mismatch: {subject!r}"


def test_reply_to_present_and_distinct_from_hermes():
    """A Reply-To header is set to bastion@corellia.local; neither tier's

    Subject equals the literal Freya/Hermes string "Hermes Agent".

    DoD trace: DOD-2-22. Grounded against
    ~/.hermes/hermes-agent/plugins/platforms/email/adapter.py:1219,1222
    (Freya's actual outbound path, text/plain-only, Subject "Hermes Agent").
    """
    mailer = _import_mailer()

    daily_subject = mailer.daily_subject("2026-07-03", 3)
    immediate_subject = mailer.immediate_subject("RDP listener open on 0.0.0.0:3389")
    assert daily_subject != "Hermes Agent"
    assert immediate_subject != "Hermes Agent"

    sent = {}

    def fake_run(cmd, input=None, **kwargs):
        sent["input"] = input
        return MagicMock(returncode=0, stderr=b"")

    with patch.object(mailer.subprocess, "run", side_effect=fake_run):
        mailer.send_mime_email(
            to="user@example.com",
            sender="bastion@corellia.local",
            subject=daily_subject,
            reply_to="bastion@corellia.local",
            plain_body="plain text body",
            html_body="<html><body>hi</body></html>",
        )

    assert "input" in sent, "send_mime_email never reached sendmail"
    msg = email.message_from_bytes(sent["input"])
    assert msg["Reply-To"] == "bastion@corellia.local", (
        f"expected Reply-To: bastion@corellia.local, got {msg['Reply-To']!r}"
    )
    assert msg["Subject"] != "Hermes Agent"

"""
test_digest.py — Daily digest MIME/Trivy-grouping/already-flagged tests (Spec #287).

digest.py already EXISTS (Spec #268); this file tests NEW behavior it must
grow:

    digest.py :: _group_trivy_by_image(findings: list[dict]) -> list[str]
        Collapses many trivy:<image>:<cve> findings for the same image into
        ONE formatted summary line per distinct image (never one line per CVE).
        Non-Trivy findings in the input are ignored by this helper (the rest
        of the digest pipeline handles those as before).

    digest.py :: send_digest(...) now builds a MIMEMultipart('alternative')
        message (plain + new HTML part) and sends it via the shared
        `mailer.send_mime_email(...)` helper (module attribute `digest.mailer`)
        instead of hand-rolling the sendmail call inline.

    digest.py's daily rollup recomputes each finding's tier via
        triage.classify_finding_tier(...) against the last_notified_finding_id
        watermark (a new bastion.db settings key written by notify.py); a
        finding that classifies "immediate" still appears in the daily
        rollup but is annotated "already flagged".

DoD coverage:
    test_trivy_grouped_per_image             -> DOD-2-10
    test_already_flagged_annotation           -> DOD-2-11
    test_daily_email_has_plain_and_html_parts -> DOD-2-13

`test_trivy_grouped_per_image` fails pre-implementation with AttributeError
(digest.py exists, but `_group_trivy_by_image` does not yet). The other two
fail via ModuleNotFoundError (mailer.py absent) or AssertionError (the
already-flagged annotation / MIME parts do not exist yet).
"""

import email
import sqlite3
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import digest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _insert_finding(
    archive_db: Path,
    key: str,
    severity: str,
    basis: str,
    matches_baseline: str,
    observation: str,
    finding_error: str | None = None,
) -> int:
    """Insert one findings row + its flagged_artifacts join row. Returns finding id."""
    conn = sqlite3.connect(str(archive_db))
    cur = conn.execute(
        """
        INSERT INTO findings
            (observation, evidence, basis, confidence, severity,
             matches_baseline, recommendation, prompt_template_version,
             model_tag, finding_error)
        VALUES (?, '[]', ?, 1.0, ?, ?, '', 'v1', 'test', ?)
        """,
        (observation, basis, severity, matches_baseline, finding_error),
    )
    finding_id = cur.lastrowid
    conn.execute(
        "INSERT INTO flagged_artifacts(key, finding_id) VALUES (?, ?)",
        (key, finding_id),
    )
    conn.commit()
    conn.close()
    return finding_id


def _set_last_notified(bastion_db: Path, finding_id: int) -> None:
    """Raw INSERT OR REPLACE into settings -- mirrors digest.py's OWN pattern.

    No set_setting() helper exists in db.py (confirmed at Spec #287 grounding
    time); this simulates notify.py having already advanced the watermark
    past `finding_id` (i.e. it was already sent as an immediate alert),
    WITHOUT depending on notify.py's own (not-yet-written) symbol names.
    """
    conn = sqlite3.connect(str(bastion_db))
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES ('last_notified_finding_id', ?)",
        (str(finding_id),),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_trivy_grouped_per_image():
    """Many trivy:<image>:<cve> findings for one image collapse to ONE line.

    DoD trace: DOD-2-10. Never one line per CVE.
    Fails pre-implementation: AttributeError (_group_trivy_by_image absent).
    """
    findings = [
        {
            "key": "trivy:containrrr/watchtower:CVE-2024-1111",
            "id": 1, "observation": "obs1", "severity": "high",
            "matches_baseline": "no", "recommendation": "", "created_at": "2026-07-01",
        },
        {
            "key": "trivy:containrrr/watchtower:CVE-2024-2222",
            "id": 2, "observation": "obs2", "severity": "critical",
            "matches_baseline": "no", "recommendation": "", "created_at": "2026-07-01",
        },
        {
            "key": "trivy:containrrr/watchtower:CVE-2024-3333",
            "id": 3, "observation": "obs3", "severity": "high",
            "matches_baseline": "no", "recommendation": "", "created_at": "2026-07-01",
        },
        {
            "key": "trivy:nginx:CVE-2024-4444",
            "id": 4, "observation": "obs4", "severity": "high",
            "matches_baseline": "no", "recommendation": "", "created_at": "2026-07-01",
        },
        {
            "key": "port:tcp/3389@0.0.0.0",
            "id": 5, "observation": "RDP open", "severity": "high",
            "matches_baseline": "no", "recommendation": "", "created_at": "2026-07-01",
        },
    ]

    grouped = digest._group_trivy_by_image(findings)

    assert len(grouped) == 2, (
        f"expected one grouped line per distinct trivy image (2), got "
        f"{len(grouped)}: {grouped!r}"
    )
    watchtower_lines = [line for line in grouped if "containrrr/watchtower" in line]
    assert len(watchtower_lines) == 1, "expected exactly one line for containrrr/watchtower"
    assert "3" in watchtower_lines[0], (
        f"expected the watchtower line to report a count of 3 CVEs: {watchtower_lines[0]!r}"
    )
    for line in grouped:
        assert "CVE-2024-" not in line, (
            f"grouped line must not enumerate individual CVE ids: {line!r}"
        )


def test_already_flagged_annotation(tmp_bastion_db, tmp_archive_db, capsys):
    """A finding that classifies immediate still appears in the daily rollup,

    annotated "already flagged" (recomputed via classify_finding_tier
    against the last_notified_finding_id watermark AT digest time).

    DoD trace: DOD-2-11.
    """
    marker_observation = "RDP listener open to all interfaces (0.0.0.0:3389)."
    finding_id = _insert_finding(
        tmp_archive_db,
        key="port:tcp/3389@0.0.0.0",
        severity="high",
        basis="OBSERVED",
        matches_baseline="no",
        observation=marker_observation,
    )
    # Simulate notify.py having already sent this finding as an immediate alert.
    _set_last_notified(tmp_bastion_db, finding_id)

    digest.send_digest(dry_run=True, bastion_db=tmp_bastion_db, archive_db=tmp_archive_db)

    out = capsys.readouterr().out
    assert marker_observation in out, "already-flagged finding must still appear in the daily rollup"
    assert "already flagged" in out.lower(), (
        "an immediate-tier finding must be annotated 'already flagged' in the daily rollup"
    )


def test_daily_email_has_plain_and_html_parts(tmp_bastion_db, tmp_archive_db):
    """The daily message is a MIMEMultipart('alternative') with BOTH parts.

    DoD trace: DOD-2-13.
    Patches only the sendmail subprocess boundary (inside the shared
    mailer.py helper) so the REAL MIME construction runs end-to-end.
    Fails pre-implementation: ModuleNotFoundError (mailer.py absent).
    """
    if "mailer" in sys.modules:
        del sys.modules["mailer"]
    sys.path.insert(0, str(BASTION_REPO))
    import mailer

    _insert_finding(
        tmp_archive_db,
        key="port:tcp/8080@0.0.0.0",
        severity="medium",
        basis="OBSERVED",
        matches_baseline="no",
        observation="Unexpected port 8080 open on all interfaces.",
    )

    sent = {}

    def fake_run(cmd, input=None, **kwargs):
        sent["input"] = input
        return MagicMock(returncode=0, stderr=b"")

    with patch.object(mailer.subprocess, "run", side_effect=fake_run):
        digest.send_digest(dry_run=False, bastion_db=tmp_bastion_db, archive_db=tmp_archive_db)

    assert "input" in sent, "digest.send_digest never reached sendmail via the shared mailer"
    msg = email.message_from_bytes(sent["input"])
    assert msg.is_multipart(), "daily email must be a MIMEMultipart message"
    content_types = {part.get_content_type() for part in msg.walk()}
    assert "text/plain" in content_types, "daily email is missing its text/plain alternative part"
    assert "text/html" in content_types, "daily email is missing its text/html part"

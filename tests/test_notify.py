"""
test_notify.py — Immediate-alert orchestration tests for Bastion (Spec #287).

Interface assumed (does not exist yet — TDD red state):
    notify.py :: send_notifications(dry_run: bool = False,
                                     bastion_db: Path | None = None,
                                     archive_db: Path | None = None) -> None
        Mirrors digest.py::send_digest's signature/contract exactly. Applies
        `finding_error IS NULL AND id > last_notified_finding_id` BEFORE
        calling triage.classify_finding_tier, sends via `notify.mailer`
        (the shared mailer.py helper -- exposed as the module attribute
        `notify.mailer` so tests can patch `notify.mailer.send_mime_email`),
        and advances the watermark ONLY after a successful send. --dry-run
        never sends and never advances the watermark (mirrors
        digest.py:232-238).

    notify.py :: _get_last_notified_id(bastion_db: Path) -> int
        Mirrors digest.py:52 _get_last_digested_id. Defaults to 0 when the
        'last_notified_finding_id' settings key is absent.

    notify.py :: _set_last_notified_id(bastion_db: Path, finding_id: int) -> None
        Mirrors digest.py:65 _set_last_digested_id.

DoD coverage:
    test_watermark_defaults_and_advances       -> DOD-2-05
    test_dry_run_does_not_advance_watermark     -> DOD-2-05b

All tests MUST FAIL before notify.py exists (ModuleNotFoundError).
"""

import sqlite3
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_notify():
    """Import notify module fresh. Raises ModuleNotFoundError if absent."""
    if "notify" in sys.modules:
        del sys.modules["notify"]
    sys.path.insert(0, str(BASTION_REPO))
    import notify
    return notify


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


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_watermark_defaults_and_advances(tmp_bastion_db, tmp_archive_db):
    """last_notified_finding_id defaults to 0, then advances after a successful send.

    DoD trace: DOD-2-05.
    Fails pre-implementation: ModuleNotFoundError (notify.py absent).
    """
    notify = _import_notify()

    finding_id = _insert_finding(
        tmp_archive_db,
        key="port:tcp/3389@0.0.0.0",
        severity="high",
        basis="OBSERVED",
        matches_baseline="no",
        observation="RDP listener open to all interfaces (0.0.0.0:3389).",
    )

    assert notify._get_last_notified_id(tmp_bastion_db) == 0, (
        "watermark must default to 0 when the settings key is absent"
    )

    fake_sent = MagicMock(returncode=0, stderr=b"")
    with patch.object(notify.mailer, "send_mime_email", return_value=fake_sent) as mock_send:
        notify.send_notifications(bastion_db=tmp_bastion_db, archive_db=tmp_archive_db)

    assert mock_send.called, "send_notifications did not attempt to send the immediate alert"
    assert notify._get_last_notified_id(tmp_bastion_db) == finding_id, (
        "watermark must advance to the sent finding's id after a successful send"
    )


def test_dry_run_does_not_advance_watermark(tmp_bastion_db, tmp_archive_db):
    """--dry-run never sends mail and never advances the watermark.

    DoD trace: DOD-2-05b. Mirrors digest.py:232-238.
    Fails pre-implementation: ModuleNotFoundError (notify.py absent).
    """
    notify = _import_notify()

    _insert_finding(
        tmp_archive_db,
        key="port:tcp/3389@0.0.0.0",
        severity="high",
        basis="OBSERVED",
        matches_baseline="no",
        observation="RDP listener open to all interfaces (0.0.0.0:3389).",
    )

    with patch.object(notify.mailer, "send_mime_email") as mock_send:
        notify.send_notifications(
            dry_run=True, bastion_db=tmp_bastion_db, archive_db=tmp_archive_db
        )

    mock_send.assert_not_called()
    assert notify._get_last_notified_id(tmp_bastion_db) == 0, (
        "watermark must NOT advance on --dry-run"
    )

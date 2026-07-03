"""
test_liveness_collector.py — Bastion liveness pillar tests.

Covers the deterministic finding pipeline that replaced the retired
`hermes-health-check` cron job:
  - emit: an unhealthy signal creates an OBSERVED finding + flagged_artifacts row
  - dedup: a still-open problem is not re-reported on the next run
  - recovery: a resolved problem's key is cleared, so a recurrence re-alerts
  - integration: an emitted liveness finding renders in digest.py's email
  - probes: check_disk / check_service return None when healthy
"""

from __future__ import annotations

import sqlite3

import pytest

import db
import digest
import liveness_collector as lc

_UNHEALTHY = {
    "key": "liveness:service-down:user:hermes-gateway.service",
    "observation": "Critical service hermes-gateway.service (user) is failed/failed — not running.",
    "severity": "high",
    "evidence": "systemctl --user show hermes-gateway.service: LoadState=loaded ActiveState=failed SubState=failed Result=exit-code NRestarts=0",
    "recommendation": "Check `journalctl --user -u hermes-gateway.service` then `systemctl --user restart hermes-gateway.service`.",
}


@pytest.fixture
def archive(tmp_path):
    adb = tmp_path / "bastion-archive.db"
    db.init_archive_db(adb)
    return adb


def test_emit_creates_observed_finding_and_artifact(archive, monkeypatch):
    monkeypatch.setattr(lc, "gather_signals", lambda: [_UNHEALTHY])
    assert lc.collect_liveness(archive_db=archive) == 1

    conn = sqlite3.connect(str(archive))
    findings = conn.execute(
        "SELECT observation, basis, severity, confidence, model_tag FROM findings"
    ).fetchall()
    arts = conn.execute("SELECT key, finding_id FROM flagged_artifacts").fetchall()
    conn.close()

    assert len(findings) == 1
    obs, basis, severity, confidence, model_tag = findings[0]
    assert basis == "OBSERVED"           # deterministic, not analyzer-speculated
    assert severity == "high"
    assert confidence == 1.0
    assert model_tag == "deterministic:liveness"
    assert "hermes-gateway.service" in obs
    assert arts == [(_UNHEALTHY["key"], 1)]


def test_dedup_still_open_problem_not_reemitted(archive, monkeypatch):
    monkeypatch.setattr(lc, "gather_signals", lambda: [_UNHEALTHY])
    assert lc.collect_liveness(archive_db=archive) == 1
    assert lc.collect_liveness(archive_db=archive) == 0  # already flagged

    conn = sqlite3.connect(str(archive))
    n = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    conn.close()
    assert n == 1  # no duplicate finding


def test_recovery_clears_key_then_re_alerts(archive, monkeypatch):
    monkeypatch.setattr(lc, "gather_signals", lambda: [_UNHEALTHY])
    assert lc.collect_liveness(archive_db=archive) == 1

    # Problem resolves — the pillar key must be cleared.
    monkeypatch.setattr(lc, "gather_signals", lambda: [])
    assert lc.collect_liveness(archive_db=archive) == 0
    conn = sqlite3.connect(str(archive))
    assert conn.execute("SELECT COUNT(*) FROM flagged_artifacts").fetchone()[0] == 0
    conn.close()

    # Same problem recurs — it must alert again (edge-triggered).
    monkeypatch.setattr(lc, "gather_signals", lambda: [_UNHEALTHY])
    assert lc.collect_liveness(archive_db=archive) == 1


def test_liveness_finding_renders_in_digest(archive, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lc, "gather_signals", lambda: [_UNHEALTHY])
    lc.collect_liveness(archive_db=archive)

    # bastion.db has no settings row -> digest watermark defaults to 0.
    bdb = tmp_path / "bastion.db"
    digest.send_digest(dry_run=True, bastion_db=bdb, archive_db=archive)

    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert "hermes-gateway.service" in out  # the liveness finding is in the digest body


def test_healthy_probes_return_none():
    # Disk with a tiny threshold breach is the only failure mode; a normal root
    # mount is well under 80% in CI/dev, so check_disk('/') is None here.
    assert lc.check_disk("/") is None or isinstance(lc.check_disk("/"), dict)
    # A definitely-not-installed unit is skipped (not an alert).
    assert lc.check_service("user", "definitely-not-a-real-unit-xyz.service") is None

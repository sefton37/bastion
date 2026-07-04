"""
test_analyzer_resilience.py — Ollama-outage resilience tests (Spec #286, part 1b).

Issue #404. Bastion's analyzer silently lost findings during a transient
Ollama/GPU outage: the daemon flagged errored artifacts as already-analyzed
(so they were never retried) and advanced its watermark past them (so the
underlying events were never re-fetched either). This file defines the
INTENDED post-fix contract for that resilience work.

DoD coverage:
  test_errored_artifact_not_flagged              -> DOD-1-08 (1b-ii: gate the
                                                     flagged_artifacts INSERT on
                                                     a non-error finding)
  test_successful_artifact_still_flagged         -> DOD-1-09 (regression guard:
                                                     the gate must not also
                                                     swallow real findings)
  test_watermark_holds_on_error                  -> DOD-1-10 (1b-iii: do not
                                                     advance last_analyzed_event_id
                                                     past an errored event)
  test_watermark_advances_on_full_success        -> DOD-1-11 (regression guard:
                                                     a clean run must still advance)
  test_retry_after_recovery_produces_real_finding -> DOD-1-12 (1b-iv: bounded
                                                     retry/backoff recovers)
  test_retry_recovers_within_bounded_attempts    -> DOD-1-14 (retry succeeds
                                                     within _OLLAMA_MAX_ATTEMPTS)
  test_retry_gives_up_within_bounded_time        -> DOD-1-15 (retries are
                                                     BOUNDED -- must not hang)

ALL tests mock urllib.request.urlopen (per the existing convention in
tests/test_analyzer.py) -- NONE call live Ollama. The daemon-level tests
(flagged/watermark) drive daemon._analyze_job() end-to-end against isolated
tmp-path DBs, mirroring the exact pattern already used by
test_per_artifact_three_distinct_events_produce_three_findings and
test_dedup_same_artifact_not_reflagged in tests/test_analyzer.py -- this
exercises the real gating/watermark code paths in daemon.py, not a reimplemented
stand-in.

IMPLEMENTER NOTE (seam this test suite assumes): daemon.py's _analyze_job
(around lines 532-550, 569) currently calls analyzer.analyze_events per
artifact, then unconditionally INSERTs into flagged_artifacts, then
unconditionally advances the watermark past ALL fetched events after the loop,
regardless of any individual artifact's outcome. To satisfy DOD-1-08/1-10 the
implementer must: (a) branch on the (soon-to-exist, DOD-1-05) 'finding_error'
key in analyze_events's return dict before the flagged_artifacts INSERT, and
(b) track whether ANY artifact in this run errored, and if so hold the
watermark at (or before) the first errored event's id rather than max_event_id,
so that event is re-fetched and retried on the next 120s cycle.
"""

import json
import sqlite3
import subprocess
import sys
import time
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _import_analyzer_fresh():
    """Force a fresh import of analyzer.py (mirrors tests/test_analyzer.py)."""
    if "analyzer" in sys.modules:
        del sys.modules["analyzer"]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


def _make_ok_response(port: int, severity: str = "medium") -> MagicMock:
    """Mocked successful Ollama response, evidence-grounded on the port number.

    Evidence deliberately repeats the port digits so analyzer.py's evidence-
    grounding guard (DOD-380-10c, unrelated to this spec) does NOT neutralize
    the finding to severity='none' -- these tests need a REAL, non-neutralized
    finding to exercise the flagged_artifacts gate correctly.
    """
    fields = {
        "observation": f"tcp/{port} listening on 0.0.0.0",
        "evidence": f"tcp/{port} 0.0.0.0 LISTEN",
        "basis": "OBSERVED",
        "confidence": 0.8,
        "severity": severity,
        "matches_baseline": "no",
        "recommendation": "Investigate the open port.",
    }
    resp_body = json.dumps({"message": {"content": json.dumps(fields)}}).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = resp_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _setup_daemon_with_one_event(tmp_path, monkeypatch, diff_entry: dict):
    """Create isolated bastion.db/bastion-archive.db in tmp_path with ONE
    unexpected port_map_collector event, then import daemon.py pointed at
    those DBs.

    Mirrors the isolated-DB daemon-driving pattern already established in
    tests/test_analyzer.py (test_per_artifact_three_distinct_events_produce_three_findings,
    test_dedup_same_artifact_not_reflagged) so no production bastion.db /
    bastion-archive.db is ever touched.

    Returns the freshly-imported daemon module with .BASTION_DB / .ARCHIVE_DB
    pointed at the isolated tmp_path DBs.
    """
    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))

    for mod in list(sys.modules.keys()):
        if mod in ("db", "analyzer", "daemon", "collector", "ai_collector"):
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))

    import db as _db
    bastion_db = tmp_path / "bastion.db"
    archive_db = tmp_path / "bastion-archive.db"
    _db.init_bastion_db(bastion_db)
    _db.init_archive_db(archive_db)

    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT INTO events(source, event_type, data) VALUES (?,?,?)",
        ("port_map_collector", "port_snapshot", json.dumps({"diff": [diff_entry]})),
    )
    conn.commit()
    conn.close()

    for mod in list(sys.modules.keys()):
        if mod in ("daemon", "analyzer", "collector", "ai_collector"):
            del sys.modules[mod]

    import daemon as _daemon
    _daemon.BASTION_DB = bastion_db
    _daemon.ARCHIVE_DB = archive_db
    return _daemon


# ---------------------------------------------------------------------------
# DOD-1-08 / DOD-1-09 -- flagged_artifacts gating
# ---------------------------------------------------------------------------

def test_errored_artifact_not_flagged(tmp_path, monkeypatch):
    """A single artifact whose Ollama call errors must NOT get a flagged_artifacts row.

    DoD trace: DOD-1-08 (Spec #286, 1b-ii). If an errored artifact is flagged
    anyway, it is permanently deduped-away and its finding is lost forever on
    the very next poll of the same port -- the exact defect that poisoned
    findings 3881-3888.

    Fails pre-implementation: daemon.py currently INSERTs into flagged_artifacts
    unconditionally (line ~544-550) regardless of analyze_events's outcome, so
    flagged_count is 1, not 0.
    """
    _daemon = _setup_daemon_with_one_event(
        tmp_path, monkeypatch,
        diff_entry={"ip": "0.0.0.0", "port": 9999, "proto": "tcp", "status": "unexpected"},
    )

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")), \
         patch("time.sleep", return_value=None):
        _daemon._analyze_job()

    arc_conn = sqlite3.connect(str(_daemon.ARCHIVE_DB))
    flagged_count = arc_conn.execute("SELECT COUNT(*) FROM flagged_artifacts").fetchone()[0]
    arc_conn.close()

    assert flagged_count == 0, (
        f"Expected 0 flagged_artifacts rows after an errored analysis, got {flagged_count}. "
        "An artifact whose Ollama call failed must NOT be marked as flagged -- it must "
        "be retried on the next 120s cycle instead of being permanently deduped away "
        "(DOD-1-08 / the findings 3881-3888 outage-poisoning defect)."
    )


def test_successful_artifact_still_flagged(tmp_path, monkeypatch):
    """A real (non-error, non-neutralized) finding still gets its flagged_artifacts row.

    DoD trace: DOD-1-09 (Spec #286). Regression guard for DOD-1-08 -- the
    finding_error-aware gate must not ALSO swallow legitimate successful
    analyses (e.g. by deleting the unconditional INSERT entirely rather than
    conditioning it).

    Expected to PASS even pre-implementation (the current unconditional INSERT
    already covers the success case) -- this test exists to catch a regression
    where the DOD-1-08 fix over-corrects and stops flagging successful
    artifacts too.
    """
    _daemon = _setup_daemon_with_one_event(
        tmp_path, monkeypatch,
        diff_entry={"ip": "0.0.0.0", "port": 8888, "proto": "tcp", "status": "unexpected"},
    )

    # Spec #302: build_analyze_payload now resolves this port artifact's
    # provenance via real subprocess calls (dpkg/systemctl/ss/docker) when not
    # otherwise mocked. This test predates Spec #302 and asserts on
    # finding/flagged-row COUNTS, not provenance — pin subprocess.run to "not
    # found" (rc=1) so port 8888 deterministically resolves 'none' regardless
    # of what else happens to be listening on the host running this test.
    _no_match = subprocess.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=b"")
    with patch("urllib.request.urlopen", return_value=_make_ok_response(8888)), \
         patch("subprocess.run", return_value=_no_match):
        _daemon._analyze_job()

    arc_conn = sqlite3.connect(str(_daemon.ARCHIVE_DB))
    flagged_count = arc_conn.execute("SELECT COUNT(*) FROM flagged_artifacts").fetchone()[0]
    findings_count = arc_conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    arc_conn.close()

    assert findings_count == 1, (
        f"Expected 1 findings row for the successful analysis, got {findings_count}."
    )
    assert flagged_count == 1, (
        f"Expected 1 flagged_artifacts row after a successful, non-error, non-neutralized "
        f"analysis, got {flagged_count}. A real finding must still be deduped normally."
    )


# ---------------------------------------------------------------------------
# DOD-1-10 / DOD-1-11 -- watermark hold/advance
# ---------------------------------------------------------------------------

def test_watermark_holds_on_error(tmp_path, monkeypatch):
    """last_analyzed_event_id must NOT advance past an event whose analysis errored this run.

    DoD trace: DOD-1-10 (Spec #286, 1b-iii). The event must be re-fetched and
    retried on the next 120s cycle rather than silently skipped forever.

    Fails pre-implementation: daemon.py's _advance_watermark(max_event_id, ...)
    is called unconditionally after the per-artifact loop (line ~569),
    regardless of whether any artifact errored, so the watermark advances past
    the errored event's id instead of holding at 0.
    """
    _daemon = _setup_daemon_with_one_event(
        tmp_path, monkeypatch,
        diff_entry={"ip": "0.0.0.0", "port": 7777, "proto": "tcp", "status": "unexpected"},
    )

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")), \
         patch("time.sleep", return_value=None):
        _daemon._analyze_job()

    conn = sqlite3.connect(str(_daemon.BASTION_DB))
    row = conn.execute(
        "SELECT value FROM settings WHERE key='last_analyzed_event_id'"
    ).fetchone()
    conn.close()

    watermark = int(row[0]) if row else 0
    assert watermark == 0, (
        f"Watermark advanced to {watermark} past an errored event's id (expected to hold "
        "at 0, the value before this run). An artifact whose analysis errored this run "
        "must be retried next cycle, not silently skipped (DOD-1-10)."
    )


def test_watermark_advances_on_full_success(tmp_path, monkeypatch):
    """On a fully-successful run the watermark advances past all handled events.

    DoD trace: DOD-1-11 (Spec #286). Regression guard alongside DOD-1-10 -- a
    clean run (no errors) must still advance, or the analyzer would re-process
    the same events forever.

    Expected to PASS even pre-implementation (the current code already
    advances unconditionally, which happens to be correct in the all-success
    case) -- this test exists to catch a regression where the DOD-1-10 fix
    over-corrects and stops advancing the watermark even on success.
    """
    _daemon = _setup_daemon_with_one_event(
        tmp_path, monkeypatch,
        diff_entry={"ip": "0.0.0.0", "port": 6666, "proto": "tcp", "status": "unexpected"},
    )

    with patch("urllib.request.urlopen", return_value=_make_ok_response(6666)):
        _daemon._analyze_job()

    conn = sqlite3.connect(str(_daemon.BASTION_DB))
    max_event_id = conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
    row = conn.execute(
        "SELECT value FROM settings WHERE key='last_analyzed_event_id'"
    ).fetchone()
    conn.close()

    assert row is not None, "last_analyzed_event_id setting row was never written."
    assert int(row[0]) == max_event_id, (
        f"Watermark = {row[0]!r}, expected {max_event_id} (the only event's id) after a "
        "fully-successful run (DOD-1-11)."
    )


# ---------------------------------------------------------------------------
# DOD-1-12 / DOD-1-14 / DOD-1-15 -- bounded retry/backoff (analyzer-level)
# ---------------------------------------------------------------------------

def test_retry_after_recovery_produces_real_finding(tmp_archive_db):
    """After a transient error then recovery, a real finding is produced (finding_error is None).

    DoD trace: DOD-1-12 (Spec #286, 1b-iv -- bounded retry/backoff).

    Fails pre-implementation: analyzer.py's single try/except around the one
    urlopen call (lines 660-675) has no retry loop at all -- urlopen is called
    exactly once, so call_count never reaches 2.
    """
    analyzer = _import_analyzer_fresh()

    call_count = [0]

    def _flaky_urlopen(req, timeout=None):
        call_count[0] += 1
        if call_count[0] == 1:
            raise urllib.error.URLError("connection refused")
        return _make_ok_response(9001)

    events = [{
        "source": "port_map_collector",
        "diff": [{"ip": "0.0.0.0", "port": 9001, "proto": "tcp", "status": "unexpected"}],
    }]

    with patch("urllib.request.urlopen", side_effect=_flaky_urlopen), \
         patch("time.sleep", return_value=None):
        result = analyzer.analyze_events(events, archive_db=tmp_archive_db)

    assert call_count[0] >= 2, (
        f"urlopen was called {call_count[0]} time(s) -- analyze_events did not retry "
        "after the first transient error (DOD-1-12 requires a bounded retry/backoff "
        "loop around the Ollama call)."
    )
    assert "finding_error" in result, (
        "result has no 'finding_error' key at all -- DOD-1-05 requires analyze_events's "
        "return dict to surface finding_error (currently computed at analyzer.py:671 but "
        "dropped before the return at analyzer.py:769)."
    )
    assert result.get("finding_error") is None, (
        f"result['finding_error'] = {result.get('finding_error')!r}, expected None after "
        "the retry recovered on a later attempt."
    )


def test_retry_recovers_within_bounded_attempts(tmp_archive_db):
    """The retry succeeds within _OLLAMA_MAX_ATTEMPTS attempts.

    DoD trace: DOD-1-14 (Spec #286). Fails on every attempt up to (but not
    including) the last permitted attempt, then succeeds exactly on attempt
    number _OLLAMA_MAX_ATTEMPTS -- proves the retry loop both DOES retry AND
    is bounded to that exact count, not open-ended.

    Fails pre-implementation: analyzer._OLLAMA_MAX_ATTEMPTS does not exist yet
    (AttributeError) -- DOD-1-13 requires the symbol to appear >=2 times in
    analyzer.py source (definition + use in the retry loop condition).
    """
    analyzer = _import_analyzer_fresh()
    max_attempts = analyzer._OLLAMA_MAX_ATTEMPTS
    assert max_attempts >= 2, (
        f"_OLLAMA_MAX_ATTEMPTS = {max_attempts!r}; expected >= 2 for a bounded retry to "
        "be meaningful."
    )

    call_count = [0]

    def _fail_until_last_attempt(req, timeout=None):
        call_count[0] += 1
        if call_count[0] < max_attempts:
            raise urllib.error.URLError("connection refused")
        return _make_ok_response(9002)

    events = [{
        "source": "port_map_collector",
        "diff": [{"ip": "0.0.0.0", "port": 9002, "proto": "tcp", "status": "unexpected"}],
    }]

    with patch("urllib.request.urlopen", side_effect=_fail_until_last_attempt), \
         patch("time.sleep", return_value=None):
        result = analyzer.analyze_events(events, archive_db=tmp_archive_db)

    assert call_count[0] == max_attempts, (
        f"Expected exactly {max_attempts} urlopen calls (fails until the last permitted "
        f"attempt succeeds), got {call_count[0]}. The retry loop must be bounded by "
        "_OLLAMA_MAX_ATTEMPTS, not open-ended, and must actually use all permitted "
        "attempts when earlier ones fail."
    )
    assert "finding_error" in result, (
        "result has no 'finding_error' key -- DOD-1-05 not satisfied."
    )
    assert result.get("finding_error") is None, (
        f"result['finding_error'] = {result.get('finding_error')!r}, expected None -- "
        "the retry recovered within the bounded attempt count."
    )


def test_retry_gives_up_within_bounded_time(tmp_archive_db):
    """Retries are BOUNDED: an always-failing Ollama call gives up quickly, does not hang.

    DoD trace: DOD-1-15 (Spec #286). Wall-clock must stay well under the 120s
    analyze-cycle budget (daemon._ANALYZE_INTERVAL_SECONDS). time.sleep is
    mocked so backoff delays don't dominate the assertion -- this isolates
    "the retry loop terminates" (attempt count capped) from "the retry loop
    terminates fast in real wall-clock time" (a separate concern for the real
    backoff constants, not testable without mocking time). The attempt-count
    cap assertion holds regardless of whether time.sleep is mocked correctly,
    so it is the primary, mock-independent proof that retries are bounded.

    Fails pre-implementation: analyzer._OLLAMA_MAX_ATTEMPTS does not exist yet
    (AttributeError).
    """
    analyzer = _import_analyzer_fresh()
    max_attempts = analyzer._OLLAMA_MAX_ATTEMPTS

    call_count = [0]

    def _always_fail(req, timeout=None):
        call_count[0] += 1
        raise urllib.error.URLError("connection refused")

    events = [{
        "source": "port_map_collector",
        "diff": [{"ip": "0.0.0.0", "port": 9003, "proto": "tcp", "status": "unexpected"}],
    }]

    start = time.monotonic()
    with patch("urllib.request.urlopen", side_effect=_always_fail), \
         patch("time.sleep", return_value=None):
        result = analyzer.analyze_events(events, archive_db=tmp_archive_db)
    elapsed = time.monotonic() - start

    assert call_count[0] <= max_attempts, (
        f"urlopen was called {call_count[0]} times, expected at most {max_attempts} "
        "(_OLLAMA_MAX_ATTEMPTS). Retries must be BOUNDED, not open-ended -- an unbounded "
        "retry loop against a persistently-down Ollama would hang the 120s analyze cycle "
        "indefinitely."
    )
    assert elapsed < 60, (
        f"analyze_events took {elapsed:.2f}s wall-clock with time.sleep mocked out -- "
        "expected well under half the 120s analyze-cycle budget even accounting for "
        "unmocked per-attempt overhead. A large elapsed time here indicates the retry "
        "loop is not properly bounded (e.g. an unbounded or runaway backoff)."
    )
    assert "finding_error" in result, (
        "result has no 'finding_error' key -- DOD-1-05 not satisfied."
    )
    assert result.get("finding_error") is not None, (
        f"result['finding_error'] = {result.get('finding_error')!r}, expected a non-None "
        "error message after all retry attempts were exhausted against a persistently "
        "failing Ollama endpoint."
    )

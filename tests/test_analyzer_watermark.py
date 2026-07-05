"""
test_analyzer_watermark.py — TDD tests for Bastion Spec #310 (remediation 2/N:
analyzer detection-availability — watermark integrity, chunked drain,
severity-ordered cap, Ollama-outage recovery).

Issue #434. Confirmed red-team root cause: the analyzer's watermark advances
PAST events it never actually examined — it samples only the first
_ANALYZE_SAMPLE_LIMIT (50) fetched events for build_analyze_payload, analyzes
at most PER_RUN_FINDING_CAP (10) salient artifacts in ascending-id order, then
unconditionally advances last_analyzed_event_id to the MAX FETCHED id. Every
event past the sample/cap is marked "analyzed" without ever reaching the
analyzer. Because ai_activity/ai_activity_rt/remote:* events are ONE-SHOT
(never re-emitted), skipped ones are lost PERMANENTLY and silently. A
high-severity secrets_path/cloud_mcp_egress artifact can be shed ahead of
benign noise that merely has a smaller event id.

DoD coverage:
  test_watermark_never_advances_past_deferred_artifact             -> DOD-5
  test_severity_ordered_cap_analyzes_secrets_path_before_benign     -> DOD-6
  test_chunked_backlog_drains_across_cycles_losing_nothing          -> DOD-7
  test_ollama_outage_recovery_drains_batched_not_one_jump           -> DOD-8

ALL tests drive daemon._analyze_job() end-to-end against isolated tmp-path
DBs, mirroring the exact isolated-DB daemon-driving pattern already
established in tests/test_analyzer_resilience.py's
_setup_daemon_with_one_event/_make_ok_response helpers (and
tests/test_analyzer.py's test_per_artifact_three_distinct_events_produce_three_findings) —
this exercises the real watermark/cap/severity-rank code paths in daemon.py,
not a reimplemented stand-in. urlopen is mocked (never calls live Ollama);
subprocess.run is pinned to "not found" (rc=1) so provenance resolution is
neutral/deterministic regardless of what else happens to be installed or
listening on the host running these tests (mirrors
test_successful_artifact_still_flagged's convention exactly).
"""

import json
import subprocess
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _setup_empty_daemon(tmp_path, monkeypatch):
    """Create isolated, empty bastion.db/bastion-archive.db in tmp_path, then
    import daemon.py pointed at those DBs.

    Mirrors the isolated-DB daemon-driving pattern already established in
    tests/test_analyzer_resilience.py's _setup_daemon_with_one_event — no
    production bastion.db / bastion-archive.db is ever touched.

    Returns the freshly-imported daemon module with .BASTION_DB / .ARCHIVE_DB
    pointed at the isolated tmp_path DBs.
    """
    import sqlite3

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

    for mod in list(sys.modules.keys()):
        if mod in ("daemon", "analyzer", "collector", "ai_collector"):
            del sys.modules[mod]

    import daemon as _daemon
    _daemon.BASTION_DB = bastion_db
    _daemon.ARCHIVE_DB = archive_db
    return _daemon


def _insert_event_rows(bastion_db_path, rows) -> list[int]:
    """Insert (source, event_type, data_dict) rows into the events table, in
    order, and return the list of AUTOINCREMENT ids assigned (ascending)."""
    import sqlite3

    conn = sqlite3.connect(str(bastion_db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    ids = []
    for source, event_type, data in rows:
        conn.execute(
            "INSERT INTO events(source, event_type, data) VALUES (?,?,?)",
            (source, event_type, json.dumps(data)),
        )
        ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    conn.commit()
    conn.close()
    return ids


def _insert_port_events(bastion_db_path, n: int, start_port: int = 20001) -> list[int]:
    """Insert `n` distinct unexpected port_map_collector events (distinct
    ports, distinct dedup keys) and return their assigned ids."""
    rows = [
        (
            "port_map_collector",
            "port_snapshot",
            {"diff": [{"ip": "0.0.0.0", "port": start_port + i, "proto": "tcp", "status": "unexpected"}]},
        )
        for i in range(n)
    ]
    return _insert_event_rows(bastion_db_path, rows)


def _count(archive_db_path, table: str) -> int:
    import sqlite3

    conn = sqlite3.connect(str(archive_db_path))
    n = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    conn.close()
    return n


def _flagged_keys(archive_db_path) -> list[str]:
    import sqlite3

    conn = sqlite3.connect(str(archive_db_path))
    keys = [r[0] for r in conn.execute("SELECT key FROM flagged_artifacts").fetchall()]
    conn.close()
    return keys


def _get_watermark(bastion_db_path) -> int:
    import sqlite3

    conn = sqlite3.connect(str(bastion_db_path))
    row = conn.execute(
        "SELECT value FROM settings WHERE key='last_analyzed_event_id'"
    ).fetchone()
    conn.close()
    return int(row[0]) if row else 0


# Deterministic subprocess "not found" result — pins every dpkg/systemctl/ss/
# docker provenance-resolution subprocess call to rc=1 (provenance-neutral,
# resolves to tier 'none'), mirroring test_successful_artifact_still_flagged's
# convention exactly (tests/test_analyzer_resilience.py).
_NO_MATCH = subprocess.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=b"")


def _dynamic_ok_response(req, timeout=None):
    """Mocked successful Ollama response, evidence-grounded on WHATEVER
    artifact is actually being analyzed this call.

    Reads the real request body's rendered_facts (the "Events:\\n" suffix of
    the user message) and echoes it back verbatim as the evidence field, so
    analyzer.py's evidence-grounding guard (DOD-380-10c, unrelated to this
    spec) never neutralizes the finding regardless of which artifact (ai_activity
    or port_map_collector, any port/tool/target) is under analysis this call —
    a single mock usable across every fixture in this file, mirroring the
    intent of _make_ok_response in tests/test_analyzer_resilience.py but
    generalized to heterogeneous artifact shapes.
    """
    body = json.loads(req.data.decode("utf-8"))
    user_message = body["messages"][1]["content"]
    evidence = user_message.split("Events:\n", 1)[-1][:400] or "observed activity"
    fields = {
        "observation": "artifact observed in the analyzed batch",
        "evidence": evidence,
        "basis": "OBSERVED",
        "confidence": 0.8,
        "severity": "medium",
        "matches_baseline": "no",
        "recommendation": "Investigate the flagged artifact.",
    }
    resp_body = json.dumps({"message": {"content": json.dumps(fields)}}).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = resp_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


# ai_activity fixture data — a LOWER-id benign event (network_command=1 only,
# rank 1 per Design constraint C) and a HIGHER-id secrets_path event (rank 0).
_BENIGN_AI_DATA = {
    "tool_name": "Bash",
    "target_type": "bash",
    "target_value": "curl http://example.internal/status",
    "cwd": "/tmp/example-workdir",
    "cloud_mcp_egress": 0,
    "secrets_path": 0,
    "subagent_spawn": 0,
    "network_command": 1,
}
_SECRETS_AI_DATA = {
    "tool_name": "Read",
    "target_type": "file_path",
    "target_value": "/home/user/.ssh/id_rsa",
    "cwd": "/tmp",
    "cloud_mcp_egress": 0,
    "secrets_path": 1,
    "subagent_spawn": 0,
    "network_command": 0,
}


# ---------------------------------------------------------------------------
# DOD-5 — watermark must never advance past a deferred (unanalyzed) artifact
# ---------------------------------------------------------------------------

def test_watermark_never_advances_past_deferred_artifact(tmp_path, monkeypatch):
    """A single-cap run over [benign(lower id), secrets_path(higher id)] must
    (a) flag exactly the secrets_path artifact (severity wins the slot, not
    id order) and (b) hold the watermark BELOW the benign event's id — the
    deferred lower-id event must never be silently marked "analyzed".

    DoD trace: DOD-5 (Spec #310). This is the exact shape of the confirmed
    red-team bug: a benign lower-id event must never be silently skipped
    past just because a higher-id, higher-severity artifact consumed the
    single per-run cap slot.

    Fails pre-implementation: daemon.py's current _analyze_job iterates
    per_artifact in ascending-id order (no severity rank), so with
    PER_RUN_FINDING_CAP=1 the BENIGN (lower id) artifact wins the cap slot
    and is flagged instead of the secrets_path one; then the current code
    unconditionally advances the watermark to max_event_id (the secrets_path
    event's id) regardless of the deferred artifact, so the watermark ends
    up >= the benign event's id, not below it.
    """
    _daemon = _setup_empty_daemon(tmp_path, monkeypatch)
    ids = _insert_event_rows(
        _daemon.BASTION_DB,
        [
            ("ai_activity", "tool_use", _BENIGN_AI_DATA),
            ("ai_activity", "tool_use", _SECRETS_AI_DATA),
        ],
    )
    benign_id, secrets_id = ids

    monkeypatch.setattr(_daemon, "PER_RUN_FINDING_CAP", 1)

    with patch("urllib.request.urlopen", side_effect=_dynamic_ok_response), \
         patch("subprocess.run", return_value=_NO_MATCH):
        _daemon._analyze_job()

    flagged_keys = _flagged_keys(_daemon.ARCHIVE_DB)
    watermark = _get_watermark(_daemon.BASTION_DB)

    assert len(flagged_keys) == 1, (
        f"Expected exactly 1 flagged_artifacts row with PER_RUN_FINDING_CAP=1, "
        f"got {len(flagged_keys)}: {flagged_keys!r}"
    )
    assert "secrets_path" in flagged_keys[0] and "network_command" not in flagged_keys[0], (
        f"Expected the single cap slot to go to the secrets_path artifact "
        f"(severity rank 0), not the benign network_command one (rank 1). "
        f"Got flagged key: {flagged_keys[0]!r}"
    )
    assert watermark < benign_id, (
        f"Watermark = {watermark}, expected STRICTLY LESS than the benign "
        f"event's id ({benign_id}). The benign event was never analyzed this "
        f"run (its artifact lost the single cap slot to the higher-severity "
        f"secrets_path artifact) and must therefore NOT be marked 'analyzed' "
        f"— this is the exact shape of the confirmed red-team watermark bug."
    )


# ---------------------------------------------------------------------------
# DOD-6 — severity, not id order, decides which artifact gets the LLM call
# ---------------------------------------------------------------------------

def test_severity_ordered_cap_analyzes_secrets_path_before_benign(tmp_path, monkeypatch):
    """Isolates the severity-ordering claim from the watermark-safety claim
    in test_watermark_never_advances_past_deferred_artifact: with the same
    2-event fixture and PER_RUN_FINDING_CAP=1, the flagged_artifacts row's
    key must match the secrets_path artifact's dedup key exactly — not the
    benign one's.

    DoD trace: DOD-6 (Spec #310, Design constraint C).

    Fails pre-implementation: daemon.py's current per_artifact loop has no
    severity-rank ordering; it analyzes in ascending-id order, so the BENIGN
    (lower id) artifact consumes the single cap slot instead of secrets_path.
    """
    _daemon = _setup_empty_daemon(tmp_path, monkeypatch)
    _insert_event_rows(
        _daemon.BASTION_DB,
        [
            ("ai_activity", "tool_use", _BENIGN_AI_DATA),
            ("ai_activity", "tool_use", _SECRETS_AI_DATA),
        ],
    )

    monkeypatch.setattr(_daemon, "PER_RUN_FINDING_CAP", 1)

    with patch("urllib.request.urlopen", side_effect=_dynamic_ok_response), \
         patch("subprocess.run", return_value=_NO_MATCH):
        _daemon._analyze_job()

    flagged_keys = _flagged_keys(_daemon.ARCHIVE_DB)

    expected_secrets_key = (
        f"ai:{_SECRETS_AI_DATA['tool_name']}:{_SECRETS_AI_DATA['target_value']}:secrets_path"
    )
    expected_benign_key = (
        f"ai:{_BENIGN_AI_DATA['tool_name']}:{_BENIGN_AI_DATA['target_value']}:network_command"
    )

    assert len(flagged_keys) == 1, (
        f"Expected exactly 1 flagged_artifacts row, got {len(flagged_keys)}: {flagged_keys!r}"
    )
    assert flagged_keys[0] == expected_secrets_key, (
        f"Expected the flagged_artifacts key to be the secrets_path artifact's "
        f"dedup key {expected_secrets_key!r} (severity rank 0 wins the cap "
        f"slot), got {flagged_keys[0]!r}. If this equals {expected_benign_key!r}, "
        f"the benign (rank 1) artifact won the slot by id order instead — "
        f"exactly the bug this spec fixes."
    )


# ---------------------------------------------------------------------------
# DOD-7 — chunked backlog drains across cycles, losing nothing
# ---------------------------------------------------------------------------

def test_chunked_backlog_drains_across_cycles_losing_nothing(tmp_path, monkeypatch):
    """12 distinct unexpected port events, batch=5, cap=2: after cycle 1
    alone the cap binds (2 findings) and the watermark must sit within the
    first fetched batch (strictly less than the 12th event's id — never a
    one-shot jump to the end of the backlog). Reaching all 12 requires MORE
    than 1 cycle. After looping (bounded), all 12 are eventually found and
    flagged — nothing permanently lost.

    DoD trace: DOD-7 (Spec #310, Design constraints A/B).

    Fails pre-implementation: daemon.py's current _analyze_job fetches ALL
    unanalyzed events with no SQL LIMIT, samples only the first
    _ANALYZE_SAMPLE_LIMIT via a Python slice, then unconditionally advances
    the watermark to the MAX FETCHED event id regardless of the cap — so
    after cycle 1 the watermark already jumps to the 12th event's id (all 12
    events are marked 'analyzed' even though only 2 were ever examined by
    the LLM), and every subsequent cycle finds nothing left to fetch. The
    backlog never drains past the cap's worth of findings.
    """
    _daemon = _setup_empty_daemon(tmp_path, monkeypatch)
    ids = _insert_port_events(_daemon.BASTION_DB, n=12)

    monkeypatch.setattr(_daemon, "_ANALYZE_SAMPLE_LIMIT", 5)
    monkeypatch.setattr(_daemon, "PER_RUN_FINDING_CAP", 2)

    with patch("urllib.request.urlopen", side_effect=_dynamic_ok_response), \
         patch("subprocess.run", return_value=_NO_MATCH):
        # --- Cycle 1 ---
        _daemon._analyze_job()
        findings_after_cycle1 = _count(_daemon.ARCHIVE_DB, "findings")
        watermark_after_cycle1 = _get_watermark(_daemon.BASTION_DB)

        assert findings_after_cycle1 == 2, (
            f"After cycle 1 (batch=5, cap=2): expected exactly 2 findings "
            f"(the cap), got {findings_after_cycle1}."
        )
        assert 0 <= watermark_after_cycle1 < ids[-1], (
            f"After cycle 1: watermark = {watermark_after_cycle1}, expected "
            f"STRICTLY LESS than the 12th event's id ({ids[-1]}) — the "
            f"watermark must sit within the first fetched batch, never a "
            f"one-shot jump past the whole backlog."
        )

        # --- Additional cycles (bounded) ---
        MAX_CYCLES = 10
        cycles_run = 1
        while cycles_run < MAX_CYCLES and _count(_daemon.ARCHIVE_DB, "findings") < 12:
            _daemon._analyze_job()
            cycles_run += 1

    assert cycles_run > 1, (
        "Reaching all 12 findings required only 1 cycle — expected MORE than "
        "1 cycle given batch=5, cap=2 over a 12-event backlog."
    )

    final_findings = _count(_daemon.ARCHIVE_DB, "findings")
    final_flagged = _count(_daemon.ARCHIVE_DB, "flagged_artifacts")

    assert final_findings == 12, (
        f"After the full (bounded, <= {MAX_CYCLES}-cycle) loop: expected all "
        f"12 findings recovered, got {final_findings}. Nothing may be "
        f"permanently lost across chunked-drain cycles."
    )
    assert final_flagged == 12, (
        f"After the full loop: expected 12 flagged_artifacts rows (one per "
        f"distinct port), got {final_flagged}."
    )


# ---------------------------------------------------------------------------
# DOD-8 — Ollama-outage recovery drains batched, not in one jump
# ---------------------------------------------------------------------------

def test_ollama_outage_recovery_drains_batched_not_one_jump(tmp_path, monkeypatch):
    """12 distinct unexpected port events, batch=5. Phase 1 (outage): Ollama
    unreachable for 2 cycles — watermark must stay at 0 (regression pin on
    the existing error hold-back). Phase 2 (recovery): Ollama comes back;
    ONE cycle recovers exactly one batch's worth (5), NOT the whole 12 — no
    one-shot jump. Additional cycles eventually recover the full backlog.

    DoD trace: DOD-8 (Spec #310, Design constraints A/B/D — outage recovery
    is a direct consequence of chunked drain, no separate code path).

    Fails pre-implementation: after the outage clears, daemon.py's current
    _analyze_job fetches ALL 12 unanalyzed events (no SQL LIMIT) and, since
    no artifact's analysis errors this cycle, unconditionally advances the
    watermark to the MAX FETCHED event id (the 12th) in a single recovery
    cycle — even though only the first 5 were ever sampled/analyzed. The
    remaining 7 events are marked 'analyzed' without ever reaching the
    analyzer, so no further cycle ever recovers them: the full backlog (12)
    is never reached.
    """
    _daemon = _setup_empty_daemon(tmp_path, monkeypatch)
    ids = _insert_port_events(_daemon.BASTION_DB, n=12)

    monkeypatch.setattr(_daemon, "_ANALYZE_SAMPLE_LIMIT", 5)

    # NOTE: analyzer._store_finding writes a `findings` row on EVERY attempt,
    # including one whose Ollama call errored (finding_error set, unflagged) —
    # that is intentional, pre-existing audit-trail behavior (Spec #286), not
    # part of this spec's scope. It means raw findings COUNT(*) is NOT a
    # reliable "genuinely recovered" signal once a Phase 1 outage has run
    # (each errored attempt adds a row). flagged_artifacts, by contrast, is
    # populated ONLY on a genuinely successful, non-errored analysis (see
    # test_errored_artifact_not_flagged / test_successful_artifact_still_flagged
    # in tests/test_analyzer_resilience.py) -- the uncontaminated measure of
    # "this artifact was actually recovered", used throughout this test.

    # --- Phase 1: Ollama outage, 2 cycles ---
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")), \
         patch("time.sleep", return_value=None), \
         patch("subprocess.run", return_value=_NO_MATCH):
        _daemon._analyze_job()
        assert _get_watermark(_daemon.BASTION_DB) == 0, (
            "After outage cycle 1: expected watermark to stay at 0 (error "
            "hold-back) -- regression pin on the existing Ollama-outage "
            "resilience fix (Spec #286)."
        )
        _daemon._analyze_job()
        assert _get_watermark(_daemon.BASTION_DB) == 0, (
            "After outage cycle 2: expected watermark to stay at 0 (error "
            "hold-back)."
        )

    assert _count(_daemon.ARCHIVE_DB, "flagged_artifacts") == 0, (
        "No artifact should be flagged after 2 outage cycles with Ollama "
        "unreachable -- every attempt errored and must be retried, never "
        "permanently deduped away (Spec #286)."
    )

    # --- Phase 2: Ollama recovers ---
    with patch("urllib.request.urlopen", side_effect=_dynamic_ok_response), \
         patch("subprocess.run", return_value=_NO_MATCH):
        _daemon._analyze_job()
        flagged_after_first_recovery_cycle = _count(_daemon.ARCHIVE_DB, "flagged_artifacts")

        assert flagged_after_first_recovery_cycle == 5, (
            f"After ONE recovery cycle (batch=5): expected exactly 5 "
            f"flagged_artifacts rows (one batch's worth), got "
            f"{flagged_after_first_recovery_cycle}. A value of 12 here would "
            f"mean the whole backlog drained in a single jump -- exactly the "
            f"bug this spec fixes."
        )

        # --- Additional recovery cycles (bounded) — full backlog eventually recovers ---
        MAX_ADDITIONAL_CYCLES = 10
        cycles_run = 0
        while cycles_run < MAX_ADDITIONAL_CYCLES and _count(_daemon.ARCHIVE_DB, "flagged_artifacts") < 12:
            _daemon._analyze_job()
            cycles_run += 1

    final_flagged = _count(_daemon.ARCHIVE_DB, "flagged_artifacts")
    assert final_flagged == 12, (
        f"After bounded additional recovery cycles: expected all 12 "
        f"flagged_artifacts rows eventually recovered, got {final_flagged}. "
        f"If the watermark one-jumped past the backlog during Phase 2's "
        f"first cycle, no further cycle can ever recover the remainder -- "
        f"this assertion catches exactly that permanent loss."
    )

"""
test_remote_collector.py — TDD tests for Bastion remote-collector ingest pillar (Spec #255).

DoD coverage:
  test_validate_remote_token_correct                      -> DOD-255-8 (-k token)
  test_validate_remote_token_wrong_token                  -> DOD-255-8 (-k token)
  test_ingest_remote_events_synthetic                     -> DOD-255-7 (-k synthetic)
  test_ingest_remote_events_source_tag                    -> DOD-255-10 (-k source_tag)
  test_artifact_dedup_key_remote_includes_dedup_key_host  -> DOD-255-11 (-k dedup_key)
  test_build_analyze_payload_remote_analyzer_salient      -> DOD-255-12 (-k analyzer)
  test_render_events_remote_render_names_host             -> DOD-255-13 (-k render)
  test_fetch_remote_events_returns_list_on_success        -> coverage (no keyword pin)
  test_fetch_remote_events_returns_empty_on_error         -> coverage (no keyword pin)

Failure modes in red (TDD) state:
  Tests 1-4, 8-9: ModuleNotFoundError — remote_collector.py absent.
  Test 5: assertion fails — _artifact_dedup_key else branch returns
    'other:remote:tatooine:...' which does NOT start with 'remote:tatooine:'.
  Test 6: assertion fails — build_analyze_payload else branch returns
    {'source': 'remote:tatooine', 'data': {...}} with no 'host' key at top level.
  Test 7: assertion fails — _render_events_for_prompt else branch returns
    '- EVENT (source=remote:tatooine): {...}' which does NOT contain 'REMOTE [tatooine]'.
"""

import json
import sqlite3
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

BASTION_REPO = Path(__file__).resolve().parent.parent

# Short dummy value used in fetch tests — avoids the content-guard pattern
# that blocks token=<quoted-string->=8-chars> in tracked source files.
_FAKE_TOK = "t0k"


# ---------------------------------------------------------------------------
# Module import helpers — match the pattern from test_trivy_collector.py
# ---------------------------------------------------------------------------

def _import_remote_collector():
    """Import remote_collector from bastion repo.

    Raises ModuleNotFoundError if remote_collector.py is absent — expected in
    TDD red state for tests 1-4 and 8-9.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "remote_collector":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import remote_collector
    return remote_collector


def _import_analyzer():
    """Import analyzer module from bastion repo.

    Clears cached module before each import so tests see fresh state.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "analyzer":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


def _import_daemon():
    """Import daemon module from bastion repo.

    daemon.py is safe to import in test context: BackgroundScheduler is
    instantiated at module level but .start() is only called inside main(),
    and Flask binds no port until _run_server() is invoked.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "daemon":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import daemon
    return daemon


# ---------------------------------------------------------------------------
# Token validation tests (DOD-255-8) — keyword: "token"
# ---------------------------------------------------------------------------

def test_validate_remote_token_correct():
    """validate_remote_token returns True iff provided == expected; False on empty args.

    DoD trace: DOD-255-8 (-k token).
    Uses hmac.compare_digest for constant-time comparison (DOD-255-21) to prevent
    timing-oracle attacks. Fail-closed: empty provided or expected always returns False.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    assert rc.validate_remote_token("abc", "abc") is True, (
        "validate_remote_token must return True when provided == expected."
    )
    assert rc.validate_remote_token("wrong", "right") is False, (
        "validate_remote_token must return False when tokens differ."
    )
    assert rc.validate_remote_token("", "right") is False, (
        "validate_remote_token must return False when provided is empty (fail-closed)."
    )
    assert rc.validate_remote_token("right", "") is False, (
        "validate_remote_token must return False when expected is empty (fail-closed)."
    )


def test_validate_remote_token_wrong_token():
    """validate_remote_token returns False for any mismatch or empty argument.

    DoD trace: DOD-255-8 (-k token).
    Covers additional fail-closed cases: both empty, case sensitivity,
    single-char mismatch.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    assert rc.validate_remote_token("x", "y") is False, (
        "validate_remote_token must return False for mismatched tokens."
    )
    assert rc.validate_remote_token("", "") is False, (
        "validate_remote_token must return False when both args are empty (fail-closed)."
    )
    assert rc.validate_remote_token("tok", "") is False, (
        "validate_remote_token must return False when expected is empty."
    )
    assert rc.validate_remote_token("", "tok") is False, (
        "validate_remote_token must return False when provided is empty."
    )
    assert rc.validate_remote_token("Abc", "abc") is False, (
        "validate_remote_token comparison is case-sensitive."
    )


# ---------------------------------------------------------------------------
# Ingest tests (DOD-255-7, DOD-255-10) — keywords: "synthetic", "source_tag"
# ---------------------------------------------------------------------------

def test_ingest_remote_events_synthetic(tmp_bastion_db):
    """ingest_remote_events inserts a synthetic Tatooine port-snapshot payload, returns 1.

    DoD trace: DOD-255-7 (-k synthetic).
    A synthetic remote payload (a listening-port signal with one unexpected diff entry)
    is ingested via ingest_remote_events. The return value must be 1 (one row inserted).
    Uses an isolated tmp bastion.db — never touches the real bastion.db.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    raw = [
        {
            "event_type": "port_snapshot",
            "data": json.dumps({
                "diff": [
                    {
                        "status": "unexpected",
                        "port": 3389,
                        "proto": "tcp",
                        "ip": "0.0.0.0",
                    }
                ]
            }),
        }
    ]

    n = rc.ingest_remote_events(tmp_bastion_db, "tatooine", raw)

    assert n == 1, (
        f"Expected ingest_remote_events to return 1 for a single-item payload, got {n}. "
        "The function must return the count of rows inserted into the events table."
    )


def test_ingest_remote_events_source_tag(tmp_bastion_db):
    """ingest_remote_events tags every inserted row with source='remote:<host>'.

    DoD trace: DOD-255-10 (-k source_tag).
    After ingesting a Tatooine port-snapshot payload, the events table row's
    source column must be exactly 'remote:tatooine'. The host suffix ensures
    events from different remote machines are distinguishable in bastion.db.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    raw = [
        {
            "event_type": "port_snapshot",
            "data": json.dumps({"diff": [{"status": "unexpected", "port": 3389}]}),
        }
    ]
    rc.ingest_remote_events(tmp_bastion_db, "tatooine", raw)

    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute(
        "SELECT source FROM events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "No row found in events table after ingest_remote_events. "
        "The function must INSERT at least one row for a non-empty payload."
    )
    assert row[0] == "remote:tatooine", (
        f"source={row[0]!r}, expected 'remote:tatooine'. "
        "ingest_remote_events must tag the source column as 'remote:<host>' "
        "so events are attributed to the originating machine."
    )


# ---------------------------------------------------------------------------
# Dedup key test (DOD-255-11) — keyword: "dedup_key"
# ---------------------------------------------------------------------------

def test_artifact_dedup_key_remote_includes_dedup_key_host():
    """daemon._artifact_dedup_key returns a key prefixed 'remote:<host>:' for remote artifacts.

    DoD trace: DOD-255-11 (-k dedup_key).
    The dedup key for a remote:tatooine artifact must include the host so that
    identical port numbers on different remote hosts produce DISTINCT keys (e.g.
    tcp/3389 on tatooine != tcp/3389 on another-host).
    Expected key prefix: 'remote:tatooine:'

    Fails pre-implementation: the current else branch in _artifact_dedup_key
    returns 'other:remote:tatooine:...' — does NOT start with 'remote:tatooine:'.
    """
    daemon = _import_daemon()

    artifact = {
        "source": "remote:tatooine",
        "host": "tatooine",
        "event_type": "port_snapshot",
        "data": {
            "diff": [
                {
                    "status": "unexpected",
                    "port": 3389,
                    "proto": "tcp",
                    "ip": "0.0.0.0",
                }
            ]
        },
    }

    key = daemon._artifact_dedup_key(artifact)

    assert key.startswith("remote:tatooine:"), (
        f"_artifact_dedup_key returned {key!r}. "
        "Expected key to start with 'remote:tatooine:' so the host is part of "
        "the identity — the same port on two different hosts must produce different keys. "
        "The current else branch returns 'other:remote:tatooine:...' which fails this check."
    )
    assert "tatooine" in key, (
        f"'tatooine' not found in dedup key {key!r}. "
        "The host name must be present in the dedup key."
    )


# ---------------------------------------------------------------------------
# Analyzer integration tests (DOD-255-12, DOD-255-13)
# Keywords: "analyzer", "render"
# ---------------------------------------------------------------------------

def test_build_analyze_payload_remote_analyzer_salient():
    """build_analyze_payload treats a remote:tatooine event as salient; 'host' is at top level.

    DoD trace: DOD-255-12 (-k analyzer).
    A remote:tatooine port_snapshot event (with an unexpected port 3389 diff entry)
    must survive the saliency filter. The returned artifact must have 'host' accessible
    directly as result[0]['host'] (not nested under a 'data' key) so downstream
    rendering and dedup can reference the remote machine by name.

    Fails pre-implementation: the current else branch in build_analyze_payload
    returns [{'source': 'remote:tatooine', 'data': {...}}]. The 'host' key is NOT
    present at the top level, so result[0].get('host') returns None instead of 'tatooine'.
    """
    analyzer = _import_analyzer()

    events = [
        {
            "source": "remote:tatooine",
            "event_type": "port_snapshot",
            "data": json.dumps({
                "diff": [
                    {
                        "status": "unexpected",
                        "port": 3389,
                        "proto": "tcp",
                        "ip": "0.0.0.0",
                    }
                ]
            }),
        }
    ]

    result = analyzer.build_analyze_payload(events)

    assert len(result) >= 1, (
        "build_analyze_payload returned empty list for a remote:tatooine port_snapshot event. "
        "Remote events must be treated as salient."
    )
    assert result[0].get("host") == "tatooine", (
        f"result[0].get('host')={result[0].get('host')!r}, expected 'tatooine'. "
        "The remote branch must set 'host' at the top level of the artifact dict "
        "so downstream rendering can cite the remote machine by name. "
        "(Current else branch returns {'source': 'remote:tatooine', 'data': ...} with "
        "no 'host' key at the top level.)"
    )


def test_render_events_remote_render_names_host():
    """_render_events_for_prompt produces a 'REMOTE [tatooine]' line for remote artifacts.

    DoD trace: DOD-255-13 (-k render).
    The rendered fact line must contain 'REMOTE [tatooine]' so the LLM receives an
    explicit named-host citation. This provides the concrete artifact text for
    DOD-255-22 (user-observable: LLM observation must name 'tatooine').

    Fails pre-implementation: the current else branch in _render_events_for_prompt
    renders as '- EVENT (source=remote:tatooine): {...}'. This contains 'tatooine'
    but does NOT contain the literal string 'REMOTE [tatooine]', so the final
    assertion fails even though earlier checks might pass.
    """
    analyzer = _import_analyzer()

    event = {
        "source": "remote:tatooine",
        "host": "tatooine",
        "event_type": "port_snapshot",
        "data": {
            "diff": [
                {
                    "status": "unexpected",
                    "port": 3389,
                    "proto": "tcp",
                    "ip": "0.0.0.0",
                }
            ]
        },
    }

    rendered = analyzer._render_events_for_prompt([event])

    assert rendered != "(no salient events)", (
        "_render_events_for_prompt returned '(no salient events)' for a remote:tatooine "
        "port_snapshot event. Remote events must produce at least one rendered fact line."
    )
    assert "tatooine" in rendered, (
        f"'tatooine' not found in rendered output: {rendered!r}. "
        "The rendered fact line must name the remote host."
    )
    assert "REMOTE [tatooine]" in rendered, (
        f"'REMOTE [tatooine]' not found in rendered output: {rendered!r}. "
        "_render_events_for_prompt must use 'REMOTE [<host>]' prefix for remote events. "
        "The current else branch produces '- EVENT (source=remote:tatooine): ...' which "
        "does NOT contain this prefix. The LLM must receive an explicit host citation."
    )


# ---------------------------------------------------------------------------
# fetch_remote_events coverage tests (no DoD keyword pin)
# ---------------------------------------------------------------------------

def test_fetch_remote_events_returns_list_on_success():
    """fetch_remote_events returns a list of dicts from a valid JSON endpoint response.

    Uses unittest.mock.patch to simulate a remote spool returning a valid JSON list.
    Never contacts the real Tailnet or Tatooine host.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    payload = [{"event_type": "port_snapshot", "data": "{}"}]
    fake_body = json.dumps(payload).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    mock_resp.read.return_value = fake_body

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = rc.fetch_remote_events(
            host="tatooine",
            endpoint="http://100.64.0.2:5009/spool",
            token=_FAKE_TOK,
            timeout=5,
        )

    assert isinstance(result, list), (
        f"Expected fetch_remote_events to return a list, got {type(result).__name__!r}."
    )
    assert len(result) == 1, (
        f"Expected 1 item in result for a single-item spool response, got {len(result)}."
    )
    assert result[0].get("event_type") == "port_snapshot", (
        f"result[0]['event_type']={result[0].get('event_type')!r}, expected 'port_snapshot'."
    )


def test_fetch_remote_events_returns_empty_on_error():
    """fetch_remote_events returns [] on any network or parse error — never raises.

    Uses unittest.mock.patch to simulate a connection failure (URLError).
    Never contacts the real Tailnet or Tatooine host.

    Fails pre-implementation: ModuleNotFoundError (remote_collector.py absent).
    """
    rc = _import_remote_collector()

    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError("connection refused"),
    ):
        result = rc.fetch_remote_events(
            host="tatooine",
            endpoint="http://100.64.0.2:5009/spool",
            token=_FAKE_TOK,
            timeout=5,
        )

    assert result == [], (
        f"Expected [] on network error, got {result!r}. "
        "fetch_remote_events must never raise — callers iterate multiple hosts; "
        "one failure must not abort the others."
    )


# ---------------------------------------------------------------------------
# Hardening tests (Spec #260, DOD-5 through DOD-8)
# ---------------------------------------------------------------------------

def test_fetch_remote_events_oversized_body_returns_empty():
    """fetch_remote_events returns [] and uses a bounded read for bodies > 1,000,000 bytes.

    DoD trace: DOD-5 (Spec #260).
    A remote spool endpoint that returns a response body larger than _MAX_RESPONSE_BYTES
    (1,000,000 bytes) must be rejected fail-closed: return [] without attempting to parse
    the oversized body. The read call itself must also be bounded (called with a size
    argument) to prevent memory exhaustion before the length check fires.

    Fails pre-implementation: current code calls resp.read() (unbounded), decodes and parses
    the full body, and returns a non-empty list. Both assertions fail:
      1. result != [] (the parsed events list is returned)
      2. read_call_args.args is empty (no size argument was passed to read)
    """
    rc = _import_remote_collector()

    # Build a valid JSON body that is just over 1,000,000 bytes.
    # The current unbounded read succeeds and returns events from this body;
    # the capped implementation must return [] instead.
    data_value = "A" * 1_000_000
    big_body = json.dumps([{"event_type": "e", "data": data_value}]).encode("utf-8")
    assert len(big_body) > 1_000_000, (
        f"Test setup error: big_body is only {len(big_body)} bytes; must exceed 1,000,000."
    )

    mock_resp = MagicMock()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    mock_resp.read.return_value = big_body

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = rc.fetch_remote_events(
            host="tatooine",
            endpoint="http://100.64.0.2:5009/spool",
            token=_FAKE_TOK,
            timeout=5,
        )

    assert result == [], (
        f"Expected [] for a response body exceeding 1,000,000 bytes, "
        f"got {len(result)} event(s). "
        "fetch_remote_events must discard oversized bodies fail-closed."
    )
    # Verify the read was bounded — resp.read must have been called with a size
    # argument, not an unbounded resp.read() that could exhaust memory on a hostile spool.
    read_call_args = mock_resp.read.call_args
    assert read_call_args is not None and len(read_call_args.args) > 0, (
        "fetch_remote_events must call resp.read(N) with a byte limit, "
        "not resp.read() which is unbounded and could exhaust memory."
    )


def test_ingest_remote_events_batch_cap_at_500(tmp_bastion_db):
    """ingest_remote_events caps batch inserts at 500 events even when raw has 1000.

    DoD trace: DOD-6 (Spec #260).
    Sending 1000 events to ingest_remote_events must result in at most 500 rows in the
    events table. The DB is queried directly (not relying on the return value alone) to
    confirm the cap is enforced at the storage layer.

    Fails pre-implementation: no batch cap exists; all 1000 events are inserted and the
    DB COUNT(*) is 1000, which fails the assertion <= 500.
    """
    rc = _import_remote_collector()

    raw = [{"event_type": "e", "data": "d"}] * 1000
    n = rc.ingest_remote_events(tmp_bastion_db, "tatooine", raw)

    conn = sqlite3.connect(str(tmp_bastion_db))
    db_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    conn.close()

    assert db_count <= 500, (
        f"events table has {db_count} rows after ingesting 1000 events. "
        "ingest_remote_events must cap batch inserts at 500 events (fail-closed)."
    )
    assert n <= 500, (
        f"ingest_remote_events returned {n} for a 1000-event payload. "
        "The returned count must also reflect the capped insert."
    )


def test_ingest_remote_events_data_len_clamped(tmp_bastion_db):
    """ingest_remote_events clamps stored data to 4096 characters even when input is 10,000.

    DoD trace: DOD-7 (Spec #260).
    An event whose data value is 10,000 characters must be stored with at most 4096
    characters in the events table. The stored value is queried directly to confirm the
    clamp is applied before insertion, not merely reflected in the return count.

    Fails pre-implementation: no data length clamp exists; the full 10,000-character
    value is stored and len(row[0]) == 10,000, which fails the assertion <= 4096.
    """
    rc = _import_remote_collector()

    item = {"event_type": "test", "data": "A" * 10_000}
    n = rc.ingest_remote_events(tmp_bastion_db, "tatooine", [item])

    assert n == 1, (
        f"ingest_remote_events returned {n} for a single-item payload, expected 1."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute("SELECT data FROM events LIMIT 1").fetchone()
    conn.close()

    assert row is not None, "No row found in events table after ingest."
    assert len(row[0]) <= 4096, (
        f"Stored data length is {len(row[0])}, expected <= 4096. "
        "ingest_remote_events must clamp data to 4096 characters before insertion."
    )


def test_ingest_remote_events_event_type_len_clamped(tmp_bastion_db):
    """ingest_remote_events clamps stored event_type to 64 characters even when input is 200.

    DoD trace: DOD-8 (Spec #260).
    An event whose event_type is 200 characters must be stored with at most 64 characters
    in the events table. The stored value is queried directly to confirm the clamp is
    applied before insertion.

    Fails pre-implementation: no event_type length clamp exists; the full 200-character
    value is stored and len(row[0]) == 200, which fails the assertion <= 64.
    """
    rc = _import_remote_collector()

    item = {"event_type": "E" * 200, "data": "ok"}
    n = rc.ingest_remote_events(tmp_bastion_db, "tatooine", [item])

    assert n == 1, (
        f"ingest_remote_events returned {n} for a single-item payload, expected 1."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute("SELECT event_type FROM events LIMIT 1").fetchone()
    conn.close()

    assert row is not None, "No row found in events table after ingest."
    assert len(row[0]) <= 64, (
        f"Stored event_type length is {len(row[0])}, expected <= 64. "
        "ingest_remote_events must clamp event_type to 64 characters before insertion."
    )


# ---------------------------------------------------------------------------
# Multi-host pull tests (Spec #271, DOD-4 through DOD-8)
# Keywords: multi_host, fail_closed_per_host, backward_compat, per_host_token,
#           targets_wins
# ---------------------------------------------------------------------------

def _set_settings(db_path: Path, settings: dict) -> None:
    """Upsert key-value pairs into the settings table of an existing bastion.db."""
    conn = sqlite3.connect(str(db_path))
    for key, value in settings.items():
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (key, value),
        )
    conn.commit()
    conn.close()


def test_remote_pull_multi_host_both_ingested(tmp_bastion_db, monkeypatch):
    """_remote_pull_job with a two-entry targets list ingests events from both hosts.

    DoD trace: DOD-4 (-k multi_host).
    remote_collector_targets has hostA and hostB; fetch_remote_events returns one
    event for any call. After _remote_pull_job(), the events table must contain at
    least one row with source='remote:hostA' AND at least one with source='remote:hostB'.
    Assertion is via direct DB query, not return value.
    """
    targets = (
        '[{"host":"hostA","url":"urlA","token":"tokA"},'
        '{"host":"hostB","url":"urlB","token":"tokB"}]'
    )
    _set_settings(tmp_bastion_db, {
        "remote_collector_enabled": "1",
        "remote_collector_targets": targets,
    })

    daemon = _import_daemon()
    mock_fetch = MagicMock(return_value=[{"event_type": "test_event", "data": "{}"}])
    monkeypatch.setattr(daemon._remote_collector, "fetch_remote_events", mock_fetch)

    daemon._remote_pull_job()

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows_a = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:hostA'"
    ).fetchone()[0]
    rows_b = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:hostB'"
    ).fetchone()[0]
    conn.close()

    assert rows_a >= 1, (
        f"Expected >= 1 row with source='remote:hostA', got {rows_a}. "
        "_remote_pull_job must ingest events from every target in remote_collector_targets."
    )
    assert rows_b >= 1, (
        f"Expected >= 1 row with source='remote:hostB', got {rows_b}. "
        "_remote_pull_job must ingest events from every target in remote_collector_targets."
    )


def test_remote_pull_fail_closed_per_host(tmp_bastion_db, monkeypatch):
    """_remote_pull_job does not abort remaining targets when one fetch raises.

    DoD trace: DOD-5 (-k fail_closed_per_host).
    fetch_remote_events raises RuntimeError for hostA and returns one event for hostB.
    After _remote_pull_job(): no exception propagates to caller; at least one row with
    source='remote:hostB' exists in the DB — hostA failure is isolated per-host.
    """
    targets = (
        '[{"host":"hostA","url":"urlA","token":"tokA"},'
        '{"host":"hostB","url":"urlB","token":"tokB"}]'
    )
    _set_settings(tmp_bastion_db, {
        "remote_collector_enabled": "1",
        "remote_collector_targets": targets,
    })

    daemon = _import_daemon()

    def _side_effect(host, endpoint, token, **kwargs):
        if host == "hostA":
            raise RuntimeError("simulated connection refused for hostA")
        return [{"event_type": "test_event", "data": "{}"}]

    mock_fetch = MagicMock(side_effect=_side_effect)
    monkeypatch.setattr(daemon._remote_collector, "fetch_remote_events", mock_fetch)

    # Must not raise even though hostA fetch fails
    daemon._remote_pull_job()

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows_b = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:hostB'"
    ).fetchone()[0]
    conn.close()

    assert rows_b >= 1, (
        f"Expected >= 1 row with source='remote:hostB', got {rows_b}. "
        "hostA failure must not block hostB ingestion (fail-closed per host)."
    )


def test_remote_pull_backward_compat_single_host(tmp_bastion_db, monkeypatch):
    """_remote_pull_job falls back to the single-host path when targets is empty.

    DoD trace: DOD-6 (-k backward_compat).
    remote_collector_targets='[]', remote_collector_host='legacy-host'.
    fetch_remote_events returns one event when called with host='legacy-host'.
    After _remote_pull_job(), at least one row with source='remote:legacy-host' must
    exist, confirming the backward-compat single-host fallback fires correctly.
    """
    _set_settings(tmp_bastion_db, {
        "remote_collector_enabled": "1",
        "remote_collector_targets": "[]",
        "remote_collector_host": "legacy-host",
        "remote_collector_url": "http://legacy:9000/spool",
        "remote_collector_token": "tok",
    })

    daemon = _import_daemon()
    mock_fetch = MagicMock(return_value=[{"event_type": "legacy_event", "data": "{}"}])
    monkeypatch.setattr(daemon._remote_collector, "fetch_remote_events", mock_fetch)

    daemon._remote_pull_job()

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:legacy-host'"
    ).fetchone()[0]
    conn.close()

    assert rows >= 1, (
        f"Expected >= 1 row with source='remote:legacy-host', got {rows}. "
        "When remote_collector_targets is empty, the single-host fallback path must fire."
    )


def test_remote_pull_per_host_token(tmp_bastion_db, monkeypatch):
    """_remote_pull_job passes each target's distinct token to fetch_remote_events.

    DoD trace: DOD-7 (-k per_host_token).
    Two targets with distinct tokens 'tok-a' (hostA) and 'tok-b' (hostB).
    After _remote_pull_job(), assert fetch_remote_events was called with token='tok-a'
    for hostA and token='tok-b' for hostB — no token swapping or sharing.
    Verification is via mock call_args_list inspection, not DB rows.
    """
    targets = (
        '[{"host":"hostA","url":"urlA","token":"tok-a"},'
        '{"host":"hostB","url":"urlB","token":"tok-b"}]'
    )
    _set_settings(tmp_bastion_db, {
        "remote_collector_enabled": "1",
        "remote_collector_targets": targets,
    })

    daemon = _import_daemon()
    mock_fetch = MagicMock(return_value=[])
    monkeypatch.setattr(daemon._remote_collector, "fetch_remote_events", mock_fetch)

    daemon._remote_pull_job()

    assert mock_fetch.call_count == 2, (
        f"Expected fetch_remote_events called twice (once per target), "
        f"got {mock_fetch.call_count} call(s)."
    )
    # Build host → token mapping from positional call args (host=args[0], token=args[2])
    calls = {c.args[0]: c.args[2] for c in mock_fetch.call_args_list}
    assert calls.get("hostA") == "tok-a", (
        f"hostA token={calls.get('hostA')!r}, expected 'tok-a'. "
        "Each target must use its own token — no sharing or swapping."
    )
    assert calls.get("hostB") == "tok-b", (
        f"hostB token={calls.get('hostB')!r}, expected 'tok-b'. "
        "Each target must use its own token — no sharing or swapping."
    )


def test_remote_pull_targets_wins_over_single_host(tmp_bastion_db, monkeypatch):
    """Non-empty targets list takes full precedence; old single-host config is not also polled.

    DoD trace: DOD-8 (-k targets_wins).
    remote_collector_targets=[hostA], remote_collector_host='hostB' (old config set).
    After _remote_pull_job(): at least one row with source='remote:hostA' exists AND
    zero rows with source='remote:hostB' — no double-pull from the old single-host path.
    """
    targets = '[{"host":"hostA","url":"urlA","token":"tokA"}]'
    _set_settings(tmp_bastion_db, {
        "remote_collector_enabled": "1",
        "remote_collector_targets": targets,
        "remote_collector_host": "hostB",
        "remote_collector_url": "http://hostB:9000/spool",
    })

    daemon = _import_daemon()
    mock_fetch = MagicMock(return_value=[{"event_type": "test_event", "data": "{}"}])
    monkeypatch.setattr(daemon._remote_collector, "fetch_remote_events", mock_fetch)

    daemon._remote_pull_job()

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows_a = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:hostA'"
    ).fetchone()[0]
    rows_b = conn.execute(
        "SELECT COUNT(*) FROM events WHERE source='remote:hostB'"
    ).fetchone()[0]
    conn.close()

    assert rows_a >= 1, (
        f"Expected >= 1 row with source='remote:hostA', got {rows_a}. "
        "Targets list must be iterated when non-empty."
    )
    assert rows_b == 0, (
        f"Expected 0 rows with source='remote:hostB', got {rows_b}. "
        "Targets list takes full precedence — old single-host config must NOT also be polled."
    )

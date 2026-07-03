"""
test_remote_pixel_contract.py — Contract test for Bastion pixel-8-pro spool agent (Spec #266).

DoD coverage:
  test_pixel_ingest_remote_security_signal_salient  -> DOD-16
  test_pixel_render_events_for_prompt_names_pixel   -> DOD-16

Both tests PASS against committed remote_collector.py + analyzer.py — the remote:*
path is already generic. These tests lock the exact emission shape the Android
BastionSpoolServer will produce so that any ingest-pipeline regression breaks the
contract immediately.

TDD state (for the Android module — DOD-16 itself):
  These Python tests PASS now (ingest pipeline committed).
  The :bastion-agent Kotlin tests are the failing TDD red state (DOD-15).

Expected failure mode if the pipeline regresses:
  ingest_remote_events returns 0 / no rows → AssertionError on count check.
  build_analyze_payload strips remote:pixel → AssertionError on source check.
  _render_events_for_prompt returns "(no salient events)" → AssertionError on render check.
"""

import sqlite3
import sys
from pathlib import Path

BASTION_REPO = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Sample emission — exact shape BastionSpoolServer will serve at GET /spool.
# data is a dict (not pre-serialised string) — ingest_remote_events handles
# json.dumps() on the way into the DB, consistent with the Tatooine pattern.
#
# This is a sideload detection: a package whose installer is null/shell,
# indicating it was not installed via the Play Store.
# ---------------------------------------------------------------------------
SAMPLE_PIXEL_EMISSION = [
    {
        "event_type": "security_signal",
        "data": {
            "signal_type": "sideload",
            "package_name": "com.example.malicious",
        },
    }
]


# ---------------------------------------------------------------------------
# Module import helpers — mirrors test_tatooine_agent_contract.py exactly
# ---------------------------------------------------------------------------

def _import_remote_collector():
    """Import remote_collector from bastion repo with a clean sys.modules state."""
    for mod_name in list(sys.modules.keys()):
        if mod_name == "remote_collector":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import remote_collector
    return remote_collector


def _import_analyzer():
    """Import analyzer from bastion repo with a clean sys.modules state."""
    for mod_name in list(sys.modules.keys()):
        if mod_name == "analyzer":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


# ---------------------------------------------------------------------------
# Contract tests — PASS against committed ingest pipeline
# ---------------------------------------------------------------------------

def test_pixel_ingest_remote_security_signal_salient(tmp_bastion_db):
    """ingest_remote_events + build_analyze_payload treats pixel security_signal as salient.

    DoD trace: DOD-16.

    Full roundtrip: SAMPLE_PIXEL_EMISSION -> ingest_remote_events(host='pixel') ->
    DB read -> build_analyze_payload. At least one artifact must have source='remote:pixel'.

    The test locks:
      1. ingest_remote_events accepts the security_signal emission shape.
      2. At least one row is inserted with source='remote:pixel'.
      3. build_analyze_payload classifies all remote:* events as salient (passes through).
      4. The salient artifact carries source='remote:pixel'.

    Passes against committed remote_collector.py + analyzer.py (remote:* path is generic).
    """
    rc = _import_remote_collector()
    analyzer = _import_analyzer()

    count = rc.ingest_remote_events(tmp_bastion_db, "pixel", SAMPLE_PIXEL_EMISSION)

    assert count >= 1, (
        f"ingest_remote_events returned {count}; expected >= 1. "
        "Must insert at least one row for a non-empty pixel emission. "
        "Check that SAMPLE_PIXEL_EMISSION is a valid list of dicts."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute("SELECT source, event_type, data FROM events").fetchall()
    conn.close()

    assert len(rows) >= 1, (
        "No rows in events table after ingest_remote_events. "
        "ingest_remote_events must INSERT at least one row for the pixel emission."
    )
    assert any(r[0] == "remote:pixel" for r in rows), (
        f"No row with source='remote:pixel' in events table: {rows!r}. "
        "ingest_remote_events must tag source='remote:pixel' for host='pixel'."
    )

    events = [{"source": r[0], "event_type": r[1], "data": r[2]} for r in rows]
    salient = analyzer.build_analyze_payload(events)

    assert len(salient) >= 1, (
        "build_analyze_payload returned empty list for remote:pixel security_signal. "
        "Remote events are salient by default (source.startswith('remote:')). "
        "Check the remote:* branch in build_analyze_payload."
    )
    assert any(a.get("source") == "remote:pixel" for a in salient), (
        f"No artifact with source='remote:pixel' in salient list: {salient!r}. "
        "build_analyze_payload must preserve source='remote:pixel' for the pixel event."
    )


def test_pixel_render_events_for_prompt_names_pixel(tmp_bastion_db):
    """_render_events_for_prompt produces a fact line containing 'pixel' for remote:pixel events.

    DoD trace: DOD-16.

    Full roundtrip: SAMPLE_PIXEL_EMISSION -> ingest -> DB read -> build_analyze_payload ->
    _render_events_for_prompt. The rendered string must contain 'pixel' (case-insensitive)
    so the LLM observation names the phone explicitly.

    The test locks:
      1. _render_events_for_prompt produces a non-empty fact for remote:pixel events.
      2. The rendered fact contains the host name 'pixel' so the LLM can cite the phone.

    Passes against committed remote_collector.py + analyzer.py.
    The remote:* render branch emits: "- REMOTE [pixel]: <event_type> — <data_summary>"
    which places 'pixel' in the fact line at [pixel].
    """
    rc = _import_remote_collector()
    analyzer = _import_analyzer()

    rc.ingest_remote_events(tmp_bastion_db, "pixel", SAMPLE_PIXEL_EMISSION)

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute("SELECT source, event_type, data FROM events").fetchall()
    conn.close()

    events = [{"source": r[0], "event_type": r[1], "data": r[2]} for r in rows]
    salient = analyzer.build_analyze_payload(events)

    assert len(salient) >= 1, (
        "build_analyze_payload returned no salient events — cannot test render output. "
        "This is a prerequisite failure; check test_pixel_ingest_remote_security_signal_salient."
    )

    rendered = analyzer._render_events_for_prompt(salient)

    assert rendered != "(no salient events)", (
        "_render_events_for_prompt returned '(no salient events)' for a remote:pixel event. "
        "The remote:* render branch must produce at least one fact line."
    )
    assert "pixel" in rendered.lower(), (
        f"'pixel' not found in rendered output: {rendered!r}. "
        "_render_events_for_prompt must include the host name 'pixel' in the fact line "
        "(DOD-16) so the LLM observation cites the phone explicitly. "
        "Expected format: '- REMOTE [pixel]: security_signal — ...'."
    )

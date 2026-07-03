"""
test_tatooine_agent_contract.py — TDD tests for Bastion Tatooine spool agent (Spec #258, Part A).

DoD coverage:
  test_ps1_file_exists                             -> DOD-1   (file existence)
  test_ps1_binds_tailscale_ip_only                 -> DOD-5, DOD-6, DOD-7
  test_ps1_has_token_check_and_403                 -> DOD-8, DOD-9
  test_ps1_no_mutation_cmdlets                     -> DOD-13, DOD-14
  test_ingest_remote_port_snapshot_salient         -> DOD-24  (-k salient)
  test_render_events_for_prompt_names_tatooine     -> DOD-25  (-k render)
  test_dispatch_brief_exists                       -> DOD-2   (brief existence)

Expected failure modes in TDD red state:
  test_ps1_file_exists          : AssertionError — .ps1 not yet written.
  test_ps1_binds_tailscale_ip_only : AssertionError — .ps1 not yet written.
  test_ps1_has_token_check_and_403 : AssertionError — .ps1 not yet written.
  test_ps1_no_mutation_cmdlets  : AssertionError — .ps1 not yet written.
  test_dispatch_brief_exists    : AssertionError — DISPATCH-BRIEF.md not yet written.
  test_ingest_remote_port_snapshot_salient : PASSES — remote_collector + analyzer committed.
  test_render_events_for_prompt_names_tatooine : PASSES — remote_collector + analyzer committed.
"""

import sqlite3
import sys
from pathlib import Path

BASTION_REPO = Path(__file__).resolve().parent.parent
PS1_PATH = BASTION_REPO / "remote-agents" / "windows-host" / "bastion-spool-agent.ps1"
BRIEF_PATH = BASTION_REPO / "remote-agents" / "windows-host" / "DISPATCH-BRIEF.md"

# Agent-output shape exactly as bastion-spool-agent.ps1 would produce:
# data is a dict (not a pre-serialised string) — ingest_remote_events handles
# json.dumps() on the way into the DB, matching the PS1 ConvertTo-Json output
# that the fetch pipeline returns parsed via json.loads.
SAMPLE_AGENT_OUTPUT = [
    {
        "event_type": "port_snapshot",
        "data": {
            "diff": [
                {
                    "status": "unexpected",
                    "port": 3389,
                    "proto": "tcp",
                    "ip": "0.0.0.0",
                    "process": "TermService",
                }
            ]
        },
    }
]


# ---------------------------------------------------------------------------
# Module import helpers — same pattern as test_remote_collector.py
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
# Static .ps1 checks — (b) assertions; FAIL until .ps1 is written
# ---------------------------------------------------------------------------

def test_ps1_file_exists():
    """bastion-spool-agent.ps1 exists at the spec-pinned path.

    DoD trace: DOD-1.
    Fails pre-implementation: AssertionError — remote-agents/tatooine/ not yet created.
    """
    assert PS1_PATH.exists(), (
        f"bastion-spool-agent.ps1 not found at {PS1_PATH}. "
        "The spool agent script has not been written yet — TDD red state."
    )


def test_ps1_binds_tailscale_ip_only():
    """bastion-spool-agent.ps1 derives its Tailscale IP at runtime; no hardcoded peer IP; no wildcard.

    DoD trace: DOD-5 (HttpListener present), DOD-6 (no wildcard prefix),
               DOD-12 (Get-NetIPAddress derivation present), DOD-13 (no hardcoded peer IP).

    Spec #274 generalizes the agent: it must enumerate local IPv4 addresses via
    Get-NetIPAddress and select the Tailnet CGNAT address at runtime, so the same
    script deploys to any Windows host without per-host edits. No hardcoded peer IP
    literals may remain. No wildcard prefix may appear — the bind remains
    Tailscale-IP-only, just derived at runtime rather than hardcoded.

    Fails if the .ps1 has not been updated to the Spec #274 fleet-generic form.
    """
    assert PS1_PATH.exists(), (
        f"bastion-spool-agent.ps1 not found at {PS1_PATH} — TDD red state."
    )
    content = PS1_PATH.read_text(encoding="utf-8")

    assert "HttpListener" in content, (
        "HttpListener not found in bastion-spool-agent.ps1. "
        "The agent must use [System.Net.HttpListener] to serve the spool endpoint."
    )
    assert "Get-NetIPAddress" in content, (
        "'Get-NetIPAddress' not found in bastion-spool-agent.ps1. "
        "The agent must derive its Tailscale IP at runtime via Get-NetIPAddress "
        "rather than hardcoding a peer-specific IP (Spec #274 / DOD-12)."
    )
    # No hardcoded peer IP check — that absence is enforced by DOD-4 (direct grep on .ps1).
    # This test asserts the POSITIVE: runtime derivation present, no wildcard bind.
    assert "http://+" not in content, (
        "'http://+' found in bastion-spool-agent.ps1. "
        "Wildcard prefix http://+ binds all interfaces; Tailscale-only is required."
    )
    assert "http://*" not in content, (
        "'http://*' found in bastion-spool-agent.ps1. "
        "Wildcard prefix http://* binds all interfaces; Tailscale-only is required."
    )
    assert "http://0.0.0.0" not in content, (
        "'http://0.0.0.0' found in bastion-spool-agent.ps1. "
        "All-interfaces bind http://0.0.0.0 exposes port beyond Tailscale."
    )


def test_ps1_has_token_check_and_403():
    """bastion-spool-agent.ps1 checks X-Bastion-Token header and returns 403 on mismatch.

    DoD trace: DOD-8 (X-Bastion-Token present), DOD-9 (403 response on bad token).
    The agent must authenticate every request via the shared X-Bastion-Token header
    and return HTTP 403 Forbidden when the token does not match.

    Fails pre-implementation: AssertionError — .ps1 does not exist yet.
    """
    assert PS1_PATH.exists(), (
        f"bastion-spool-agent.ps1 not found at {PS1_PATH} — TDD red state."
    )
    content = PS1_PATH.read_text(encoding="utf-8")

    assert "X-Bastion-Token" in content, (
        "'X-Bastion-Token' not found in bastion-spool-agent.ps1. "
        "The agent must read and validate this header on every request (DOD-8)."
    )
    assert "403" in content, (
        "'403' not found in bastion-spool-agent.ps1. "
        "The agent must set StatusCode 403 when the token does not match (DOD-9)."
    )


def test_ps1_no_mutation_cmdlets():
    """bastion-spool-agent.ps1 contains no mutation cmdlets and no Invoke-Expression.

    DoD trace: DOD-13 (no Set-/Stop-/Start-/Remove-/Invoke-WmiMethod/Set-NetFirewall),
               DOD-14 (no Invoke-Expression).
    The spool agent is strictly read-only: it inspects the local network state and
    serves the result. It must never mutate system state or evaluate dynamic input.

    Fails pre-implementation: AssertionError — .ps1 does not exist yet.
    """
    assert PS1_PATH.exists(), (
        f"bastion-spool-agent.ps1 not found at {PS1_PATH} — TDD red state."
    )
    content_lower = PS1_PATH.read_text(encoding="utf-8").lower()

    forbidden = [
        "set-item",
        "stop-service",
        "start-service",
        "remove-item",
        "invoke-wmimethod",
        "set-netfirewall",
        "invoke-expression",
    ]
    for cmdlet in forbidden:
        assert cmdlet not in content_lower, (
            f"Forbidden cmdlet '{cmdlet}' found in bastion-spool-agent.ps1. "
            "The spool agent must be strictly read-only — no mutation or dynamic eval (DOD-13/14)."
        )


# ---------------------------------------------------------------------------
# Integration tests — (a) contract assertions; PASS on committed code
# ---------------------------------------------------------------------------

def test_ingest_remote_port_snapshot_salient(tmp_bastion_db):
    """ingest_remote_events + build_analyze_payload treats Tatooine port_snapshot as salient.

    DoD trace: DOD-24 (-k salient).
    Full roundtrip: SAMPLE_AGENT_OUTPUT → ingest_remote_events(host='tatooine') →
    DB read → build_analyze_payload. At least one artifact in the salient list
    must have source='remote:tatooine'.

    This test exercises the committed ingest/analyzer pipeline against the exact
    JSON shape the PowerShell spool agent will produce. The data field is a dict
    (not pre-serialised), matching the fetch pipeline's json.loads output.

    PASSES pre-implementation (remote_collector.py + analyzer.py committed at
    commits 474f4b6 / 36f98a2). Fails only if those modules are removed or broken.
    """
    rc = _import_remote_collector()
    analyzer = _import_analyzer()

    rc.ingest_remote_events(tmp_bastion_db, "tatooine", SAMPLE_AGENT_OUTPUT)

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT source, event_type, data FROM events"
    ).fetchall()
    conn.close()

    assert len(rows) >= 1, (
        "No rows in events table after ingest_remote_events. "
        "ingest_remote_events must INSERT at least one row for a non-empty payload."
    )

    events = [{"source": r[0], "event_type": r[1], "data": r[2]} for r in rows]
    salient = analyzer.build_analyze_payload(events)

    assert len(salient) >= 1, (
        "build_analyze_payload returned empty list for a remote:tatooine port_snapshot. "
        "Remote events must be salient by default (source.startswith('remote:'))."
    )
    assert any(a.get("source") == "remote:tatooine" for a in salient), (
        f"No artifact with source='remote:tatooine' in salient list: {salient!r}. "
        "build_analyze_payload must preserve the source tag for remote events."
    )


def test_render_events_for_prompt_names_tatooine(tmp_bastion_db):
    """_render_events_for_prompt produces a fact line containing 'tatooine' for remote events.

    DoD trace: DOD-25 (-k render).
    Full roundtrip: SAMPLE_AGENT_OUTPUT → ingest_remote_events → DB read →
    build_analyze_payload → _render_events_for_prompt. The rendered fact string
    must contain 'tatooine' (case-insensitive) so the LLM receives an explicit
    host citation.

    PASSES pre-implementation (remote_collector.py + analyzer.py committed).
    """
    rc = _import_remote_collector()
    analyzer = _import_analyzer()

    rc.ingest_remote_events(tmp_bastion_db, "tatooine", SAMPLE_AGENT_OUTPUT)

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT source, event_type, data FROM events"
    ).fetchall()
    conn.close()

    events = [{"source": r[0], "event_type": r[1], "data": r[2]} for r in rows]
    salient = analyzer.build_analyze_payload(events)

    assert len(salient) >= 1, (
        "build_analyze_payload returned no salient events — cannot test render output."
    )

    rendered = analyzer._render_events_for_prompt(salient)

    assert rendered != "(no salient events)", (
        "_render_events_for_prompt returned '(no salient events)' for a remote:tatooine "
        "port_snapshot. Remote events must produce at least one rendered fact line."
    )
    assert "tatooine" in rendered.lower(), (
        f"'tatooine' not found in rendered output: {rendered!r}. "
        "_render_events_for_prompt must name the remote host in the fact line so the "
        "LLM observation can cite 'tatooine' explicitly (DOD-25, DOD-255-22)."
    )


# ---------------------------------------------------------------------------
# Brief existence check — FAIL until DISPATCH-BRIEF.md is written
# ---------------------------------------------------------------------------

def test_dispatch_brief_exists():
    """DISPATCH-BRIEF.md exists at the spec-pinned path.

    DoD trace: DOD-2.
    Fails pre-implementation: AssertionError — remote-agents/tatooine/ not yet created.
    """
    assert BRIEF_PATH.exists(), (
        f"DISPATCH-BRIEF.md not found at {BRIEF_PATH}. "
        "The deployment brief has not been written yet — TDD red state."
    )

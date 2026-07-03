"""
test_bastion_tap.py — TDD tests for Bastion real-time AI tap (Spec #251).

DoD coverage:
  test_classify_tool_event_mcp_prefix_sets_cloud_mcp_egress_flag    -> DOD-26 (classify parity)
  test_classify_tool_event_dotenv_read_sets_secrets_path_flag       -> DOD-26 (classify parity)
  test_classify_tool_event_curl_bash_sets_network_command_flag      -> DOD-26 (classify parity)
  test_classify_tool_event_parity_with_parse_tool_use_record        -> DOD-26 (cross-module parity)
  test_hook_file_exists_and_is_executable                           -> DOD-1
  test_hook_exits_zero_on_empty_stdin                               -> DOD-7
  test_hook_exits_zero_on_malformed_json                            -> DOD-8
  test_hook_writes_cloud_mcp_egress_flag_for_mcp_tool               -> DOD-9
  test_hook_writes_secrets_path_flag_for_dotenv_read                -> DOD-10
  test_hook_writes_network_command_flag_for_curl_command            -> DOD-11
  test_hook_caps_target_value_at_512_chars                          -> DOD-12
  test_hook_does_not_write_tool_response_to_spool                   -> DOD-13
  test_spool_line_is_at_most_4096_bytes                             -> DOD-14
  test_hook_runs_under_200ms                                        -> DOD-15
  test_drain_job_inserts_ai_activity_rt_row_for_spool_line          -> DOD-19
  test_analyzer_treats_ai_activity_rt_like_ai_activity_when_flagged -> DOD-28
  test_analyzer_excludes_ai_activity_rt_events_with_no_risk_flags   -> DOD-28 (filter parity)

All tests MUST FAIL before the implementation exists for the right reason:
  - classify.py absent         -> ModuleNotFoundError
  - bastion-tap.py absent      -> subprocess exits 2 / spool not written
  - _tap_drain_job absent      -> AssertionError (hasattr check)
  - ai_activity_rt not handled -> AssertionError (wrong dict shape / not filtered)
"""

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent
HOOK_PATH = Path(os.environ.get(
    "BASTION_TAP_HOOK_PATH",
    str(Path.home() / ".claude" / "hooks" / "bastion-tap.py"),
))


# ---------------------------------------------------------------------------
# Module import helpers
# ---------------------------------------------------------------------------

def _import_classify():
    """Import classify module from bastion repo.

    Raises ModuleNotFoundError if classify.py is absent — expected TDD red state.
    """
    for mod in list(sys.modules.keys()):
        if mod == "classify":
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))
    import classify
    return classify


def _import_ai_collector():
    """Import ai_collector module from bastion repo."""
    for mod in list(sys.modules.keys()):
        if mod == "ai_collector":
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))
    import ai_collector
    return ai_collector


def _import_daemon():
    """Import daemon module from bastion repo.

    Safe to import in tests: Flask and APScheduler are instantiated at module level
    but neither starts threads/server until main() is called.
    """
    for mod in list(sys.modules.keys()):
        if mod == "daemon":
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))
    import daemon
    return daemon


def _import_analyzer():
    """Import analyzer module from bastion repo."""
    for mod in list(sys.modules.keys()):
        if mod == "analyzer":
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


# ---------------------------------------------------------------------------
# Hook invocation helper
# ---------------------------------------------------------------------------

def _run_hook(stdin_bytes: bytes, spool_path: Path) -> subprocess.CompletedProcess:
    """Invoke bastion-tap.py as a subprocess with given stdin and BASTION_TAP_SPOOL env."""
    env = {**os.environ, "BASTION_TAP_SPOOL": str(spool_path)}
    return subprocess.run(
        ["python3", str(HOOK_PATH)],
        input=stdin_bytes,
        env=env,
        capture_output=True,
        timeout=5,
    )


def _read_first_spool_record(spool_path: Path) -> dict:
    """Read and JSON-parse the first line of the spool file."""
    first_line = spool_path.read_text(encoding="utf-8").splitlines()[0]
    return json.loads(first_line)


# ---------------------------------------------------------------------------
# A: classify_tool_event parity tests (DOD-26)
#    All fail pre-implementation: ModuleNotFoundError (classify.py absent)
# ---------------------------------------------------------------------------

def test_classify_tool_event_mcp_prefix_sets_cloud_mcp_egress_flag():
    """classify_tool_event sets cloud_mcp_egress=1 for an mcp__claude_ai_* tool name.

    DoD trace: DOD-26 — classify_tool_event must produce identical risk flags to
    ai_collector._parse_tool_use_record for the same tool call. The mcp__claude_ai_
    prefix is the canonical cloud MCP egress signal.

    Fails pre-implementation: ModuleNotFoundError (classify.py does not exist).
    """
    classify = _import_classify()

    result = classify.classify_tool_event("mcp__claude_ai_memory__create_entities", {})

    assert result.get("cloud_mcp_egress") == 1, (
        f"cloud_mcp_egress={result.get('cloud_mcp_egress')!r} for mcp__claude_ai_* tool. "
        "Expected 1. classify_tool_event must flag cloud MCP egress (DOD-26)."
    )
    assert result.get("secrets_path") == 0, (
        f"secrets_path={result.get('secrets_path')!r}, expected 0 for an MCP tool."
    )
    assert result.get("network_command") == 0, (
        f"network_command={result.get('network_command')!r}, expected 0 for an MCP tool."
    )


def test_classify_tool_event_dotenv_read_sets_secrets_path_flag():
    """classify_tool_event sets secrets_path=1 for a Read tool on a .env file.

    DoD trace: DOD-26 — same flag logic as ai_collector._parse_tool_use_record.
    A Read on any secrets-pattern path (.env, .ssh, credentials, .pem, .key)
    must set secrets_path=1. The flag is based on path pattern, not file contents.

    Fails pre-implementation: ModuleNotFoundError (classify.py does not exist).
    """
    classify = _import_classify()

    result = classify.classify_tool_event(
        "Read", {"file_path": "/home/user/dev/myapp/.env"}
    )

    assert result.get("secrets_path") == 1, (
        f"secrets_path={result.get('secrets_path')!r} for Read of .env path. "
        "Expected 1. classify_tool_event must flag secrets-path reads (DOD-26)."
    )
    assert result.get("cloud_mcp_egress") == 0, (
        f"cloud_mcp_egress={result.get('cloud_mcp_egress')!r}, expected 0 for a Read tool."
    )
    assert result.get("network_command") == 0, (
        f"network_command={result.get('network_command')!r}, expected 0 for a Read tool."
    )


def test_classify_tool_event_curl_bash_sets_network_command_flag():
    """classify_tool_event sets network_command=1 for a Bash curl to an external host.

    DoD trace: DOD-26 — curl/wget/nc/ssh/scp to non-loopback destinations are network
    egress. Loopback destinations (127.0.0.1, localhost, ::1) must NOT set the flag
    (de-noise for local service health checks). Only external destinations flag.

    Fails pre-implementation: ModuleNotFoundError (classify.py does not exist).
    """
    classify = _import_classify()

    result = classify.classify_tool_event(
        "Bash", {"command": "curl https://api.example.com/v1/data"}
    )

    assert result.get("network_command") == 1, (
        f"network_command={result.get('network_command')!r} for external curl command. "
        "Expected 1. classify_tool_event must flag non-loopback network commands (DOD-26)."
    )
    assert result.get("cloud_mcp_egress") == 0, (
        f"cloud_mcp_egress={result.get('cloud_mcp_egress')!r}, expected 0 for a Bash tool."
    )


def test_classify_tool_event_parity_with_parse_tool_use_record_on_mcp_tool():
    """classify_tool_event and _parse_tool_use_record produce identical risk flags.

    DoD trace: DOD-26 — this is the binding parity check. The real-time hook
    (bastion-tap.py, using classify_tool_event) and the batch poller
    (ai_collector, using _parse_tool_use_record) must agree on all four risk
    flags for the same tool call. Divergence would mean the two sources have
    different threat models.

    Fails pre-implementation: ModuleNotFoundError (classify.py absent, first import fails).
    """
    classify = _import_classify()
    ai_collector = _import_ai_collector()

    tool_name = "mcp__claude_ai_mem"

    classify_result = classify.classify_tool_event(tool_name, {})

    record = {
        "type": "assistant",
        "sessionId": "s",
        "cwd": "/",
        "uuid": "u",
        "timestamp": "t",
        "message": {
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "tu_1", "name": tool_name, "input": {}}],
        },
    }
    parse_events = ai_collector._parse_tool_use_record(record)

    assert len(parse_events) == 1, (
        f"Expected 1 event from _parse_tool_use_record for a single tool_use block, "
        f"got {len(parse_events)}."
    )

    parse_result = parse_events[0]
    for flag in ("cloud_mcp_egress", "secrets_path", "subagent_spawn", "network_command"):
        assert classify_result.get(flag) == parse_result.get(flag), (
            f"classify_tool_event and _parse_tool_use_record disagree on '{flag}' "
            f"for tool_name={tool_name!r}: "
            f"classify={classify_result.get(flag)!r}, parse={parse_result.get(flag)!r}. "
            "Both must produce identical risk flags for the same input (DOD-26)."
        )


# ---------------------------------------------------------------------------
# B: bastion-tap.py hook behaviour tests
#    All fail pre-implementation: hook absent, subprocess exits rc=2
# ---------------------------------------------------------------------------

def test_hook_file_exists_and_is_executable():
    """bastion-tap.py exists at the expected hook path and is marked executable.

    DoD trace: DOD-1 — the PostToolUse settings entry references this exact path.
    The file must exist and be executable so the shell can invoke it.

    Fails pre-implementation: HOOK_PATH does not exist (AssertionError).
    """
    assert HOOK_PATH.exists(), (
        f"bastion-tap.py not found at {HOOK_PATH}. "
        "Create the hook file to satisfy DOD-1."
    )
    assert os.access(HOOK_PATH, os.X_OK), (
        f"bastion-tap.py at {HOOK_PATH} is not executable. "
        "Run chmod +x to satisfy DOD-1."
    )


def test_hook_exits_zero_on_empty_stdin(tmp_path):
    """bastion-tap.py exits 0 when stdin is empty or contains only whitespace.

    DoD trace: DOD-7 — the hook runs on every PostToolUse event. It must NEVER
    cause a non-zero exit that would interrupt the Claude session. Empty stdin
    is the degenerate case (e.g. a degenerate PostToolUse with no data).

    Fails pre-implementation: subprocess exits 2 (Python cannot find the script file).
    """
    spool = tmp_path / "tap.jsonl"
    result = _run_hook(b"", spool)

    assert result.returncode == 0, (
        f"Hook exited {result.returncode} on empty stdin, expected 0 (DOD-7). "
        f"stderr: {result.stderr.decode(errors='replace')[:300]}"
    )


def test_hook_exits_zero_on_malformed_json(tmp_path):
    """bastion-tap.py exits 0 when stdin contains unparseable JSON.

    DoD trace: DOD-8 — malformed PostToolUse data (partial write, encoding issue,
    or empty JSON object) must be silently discarded. Non-zero exit blocks the
    tool call.

    Fails pre-implementation: subprocess exits 2 (script not found).
    """
    spool = tmp_path / "tap.jsonl"
    result = _run_hook(b"NOT JSON }{", spool)

    assert result.returncode == 0, (
        f"Hook exited {result.returncode} on malformed JSON, expected 0 (DOD-8). "
        f"stderr: {result.stderr.decode(errors='replace')[:300]}"
    )


def test_hook_writes_cloud_mcp_egress_flag_for_mcp_tool(tmp_path):
    """bastion-tap.py writes cloud_mcp_egress=1 to spool for an mcp__claude_ai_* call.

    DoD trace: DOD-9 — the spool record must carry the same risk flags as the
    batch poller would compute. cloud_mcp_egress=1 for any mcp__claude_ai_ or
    mcp__claude_ prefixed tool name.

    Fails pre-implementation: hook absent, subprocess exits 2, spool not written,
    spool.read_text() raises FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    inp = json.dumps({
        "tool_name": "mcp__claude_ai_memory__create_entities",
        "tool_input": {},
        "tool_response": "",
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    record = _read_first_spool_record(spool)
    assert record.get("cloud_mcp_egress") == 1, (
        f"cloud_mcp_egress={record.get('cloud_mcp_egress')!r} in spool record. "
        "Expected 1 for mcp__claude_ai_* tool (DOD-9)."
    )


def test_hook_writes_secrets_path_flag_for_dotenv_read(tmp_path):
    """bastion-tap.py writes secrets_path=1 to spool for a Read on a .env file.

    DoD trace: DOD-10 — the hook uses classify_tool_event (same logic as the batch
    poller) to compute risk flags. A Read on a .env path is a secrets-path access.

    Fails pre-implementation: hook absent, spool not written, FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    inp = json.dumps({
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/secrets-test-sentinel.env"},
        "tool_response": "",
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    record = _read_first_spool_record(spool)
    assert record.get("secrets_path") == 1, (
        f"secrets_path={record.get('secrets_path')!r} in spool record. "
        "Expected 1 for Read of .env path (DOD-10)."
    )


def test_hook_writes_network_command_flag_for_curl_command(tmp_path):
    """bastion-tap.py writes network_command=1 to spool for a Bash curl to external host.

    DoD trace: DOD-11 — curl/wget/nc/ssh/scp to a non-loopback destination is network
    egress and must be flagged.

    Fails pre-implementation: hook absent, spool not written, FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    inp = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://example.com"},
        "tool_response": "",
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    record = _read_first_spool_record(spool)
    assert record.get("network_command") == 1, (
        f"network_command={record.get('network_command')!r} in spool record. "
        "Expected 1 for Bash curl (DOD-11)."
    )


def test_hook_caps_target_value_at_512_chars(tmp_path):
    """bastion-tap.py caps target_value in spool records at 512 characters.

    DoD trace: DOD-12 — privacy constraint. A long Bash command (e.g. a heredoc
    or a command with a 600-char URL) must be truncated to at most 512 chars
    before being written to the spool.

    Fails pre-implementation: hook absent, spool not written, FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    long_command = "curl " + "x" * 600
    inp = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": long_command},
        "tool_response": "",
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    record = _read_first_spool_record(spool)
    target_value = record.get("target_value", "")
    assert len(target_value) <= 512, (
        f"target_value has {len(target_value)} chars in spool record, expected <= 512. "
        "Privacy cap: target_value must be truncated at 512 chars (DOD-12)."
    )


def test_hook_does_not_write_tool_response_to_spool(tmp_path):
    """bastion-tap.py never includes tool_response content in the spool record.

    DoD trace: DOD-13 — privacy constraint. tool_response may contain file contents,
    command output, or LLM responses — all far too large and sensitive for the spool.
    The hook records metadata ONLY (tool_name + tool_input classification).

    Fails pre-implementation: hook absent, subprocess exits 2, spool not written,
    spool.read_text() raises FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    canary = "CANARY_SENTINEL_42"
    inp = json.dumps({
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/x"},
        "tool_response": canary,
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    spool_text = spool.read_text(encoding="utf-8")
    assert canary not in spool_text, (
        f"tool_response canary {canary!r} found in spool content. "
        "The hook must NEVER write tool_response content (DOD-13). "
        f"Spool text: {spool_text[:200]!r}"
    )


def test_spool_line_is_at_most_4096_bytes(tmp_path):
    """Each line written to the spool by bastion-tap.py is at most 4096 bytes.

    DoD trace: DOD-14 — the spool is a JSONL file appended by the hook. On Linux,
    writes of <= 4096 bytes to an O_APPEND file are atomic. Lines larger than this
    risk torn writes if the hook is invoked concurrently.

    Fails pre-implementation: hook absent, spool not written, FileNotFoundError.
    """
    spool = tmp_path / "tap.jsonl"
    long_command = "curl " + "x" * 700
    inp = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": long_command},
        "tool_response": "",
    }).encode()

    result = _run_hook(inp, spool)
    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )

    line = spool.read_text(encoding="utf-8").rstrip("\n")
    line_bytes = len(line.encode("utf-8"))
    assert line_bytes <= 4096, (
        f"Spool line is {line_bytes} bytes, expected <= 4096 (DOD-14). "
        "Each spool line must be under the atomic-write limit."
    )


def test_hook_runs_under_200ms(tmp_path):
    """bastion-tap.py completes within 200ms wall time including Python startup.

    DoD trace: DOD-15 — the hook is on the critical path of every Claude tool call.
    Python startup on this machine is ~50-80ms. The hook must have no blocking I/O
    (no DB writes, no network calls) so the total is well under 200ms.

    Fails pre-implementation: subprocess exits 2 (script not found), which makes
    the returncode assertion fail before the timing check.
    """
    spool = tmp_path / "tap.jsonl"
    inp = json.dumps({
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/x"},
        "tool_response": "",
    }).encode()

    t0 = time.time()
    result = _run_hook(inp, spool)
    elapsed_ms = int((time.time() - t0) * 1000)

    assert result.returncode == 0, (
        f"Hook exited {result.returncode}, expected 0. "
        f"stderr: {result.stderr.decode(errors='replace')[:200]}"
    )
    assert elapsed_ms < 200, (
        f"Hook took {elapsed_ms}ms, expected < 200ms (DOD-15). "
        "The hook must complete without blocking I/O."
    )


# ---------------------------------------------------------------------------
# C: drain job test (DOD-19)
#    Fails pre-implementation: AssertionError (_tap_drain_job absent from daemon.py)
# ---------------------------------------------------------------------------

def test_drain_job_inserts_ai_activity_rt_row_for_spool_line(tmp_path):
    """_tap_drain_job() reads a spool JSONL line and inserts it as source='ai_activity_rt'.

    DoD trace: DOD-19 — the drain job bridges the real-time spool and bastion.db.
    Every valid JSONL line in the spool must produce one events row with
    source='ai_activity_rt' and event_type='tool_use'.

    Uses an isolated tmp bastion.db — never touches the production DB.

    Fails pre-implementation: AssertionError at hasattr check (_tap_drain_job not
    in daemon.py).
    """
    sys.path.insert(0, str(BASTION_REPO))
    import db as _db
    db_path = tmp_path / "bastion.db"
    _db.init_bastion_db(db_path)

    spool_record = {
        "tool_name": "mcp__claude_ai_x",
        "target_type": "mcp",
        "target_value": "mcp__claude_ai_x",
        "cloud_mcp_egress": 1,
        "secrets_path": 0,
        "subagent_spawn": 0,
        "network_command": 0,
        "session_id": "test-session",
        "cwd": "/tmp",
        "ts": "2026-01-01T00:00:00Z",
    }
    spool = tmp_path / "tap.jsonl"
    spool.write_text(json.dumps(spool_record) + "\n", encoding="utf-8")

    daemon = _import_daemon()

    assert hasattr(daemon, "_tap_drain_job"), (
        "_tap_drain_job not found in daemon.py. "
        "Add the drain job function to satisfy DOD-16/DOD-19."
    )
    assert hasattr(daemon, "_TAP_SPOOL_PATH"), (
        "_TAP_SPOOL_PATH constant not found in daemon.py. "
        "Add the spool path constant to satisfy DOD-17."
    )
    assert hasattr(daemon, "_tap_wm"), (
        "_tap_wm watermark variable not found in daemon.py. "
        "Add the byte-offset watermark to satisfy DOD-27."
    )

    original_db = daemon.BASTION_DB
    original_spool = daemon._TAP_SPOOL_PATH
    original_wm = daemon._tap_wm

    try:
        daemon.BASTION_DB = db_path
        daemon._TAP_SPOOL_PATH = spool
        daemon._tap_wm = 0

        daemon._tap_drain_job()
    finally:
        daemon.BASTION_DB = original_db
        daemon._TAP_SPOOL_PATH = original_spool
        daemon._tap_wm = original_wm

    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT source, event_type FROM events WHERE source='ai_activity_rt' LIMIT 1"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "No ai_activity_rt row found in events after _tap_drain_job(). "
        "The drain job must insert spool records with source='ai_activity_rt' (DOD-19)."
    )
    assert row[0] == "ai_activity_rt", (
        f"event source={row[0]!r}, expected 'ai_activity_rt'."
    )
    assert row[1] == "tool_use", (
        f"event_type={row[1]!r}, expected 'tool_use'."
    )


# ---------------------------------------------------------------------------
# D: analyzer tests (DOD-28)
#    Both tests fail pre-implementation: the current else-branch in
#    build_analyze_payload wraps ai_activity_rt in {"source":..., "data":...}
#    rather than treating it identically to ai_activity.
# ---------------------------------------------------------------------------

def test_analyzer_treats_ai_activity_rt_like_ai_activity_when_flagged():
    """build_analyze_payload returns the raw event dict for a flagged ai_activity_rt event.

    DoD trace: DOD-28 — ai_activity_rt must be treated IDENTICALLY to ai_activity,
    not as an unknown-source pass-through. For ai_activity, the saliency filter
    appends the parsed data dict directly (salient.append(data)). For ai_activity_rt,
    the same must happen: the item in the result list must contain 'tool_name'
    and the risk flags, NOT a {"source": ..., "data": ...} wrapper.

    Current behavior (else-branch): wraps the dict — result[0] is
    {"source": "ai_activity_rt", "data": {...}} which does NOT have 'tool_name'.

    Fails pre-implementation: AssertionError ('tool_name' not in result[0] because
    the else-branch wraps it).
    """
    analyzer = _import_analyzer()

    events = [{
        "source": "ai_activity_rt",
        "event_type": "tool_use",
        "data": json.dumps({
            "tool_name": "mcp__claude_ai_x",
            "target_type": "mcp",
            "target_value": "mcp__claude_ai_x",
            "cloud_mcp_egress": 1,
            "secrets_path": 0,
            "subagent_spawn": 0,
            "network_command": 0,
        }),
    }]

    result = analyzer.build_analyze_payload(events)

    assert len(result) >= 1, (
        f"Expected at least 1 salient event for flagged ai_activity_rt, got {len(result)}. "
        "ai_activity_rt with cloud_mcp_egress=1 must be salient (DOD-28)."
    )
    item = result[0]
    assert "tool_name" in item, (
        f"Expected the raw event dict (with 'tool_name'), got {item!r}. "
        "ai_activity_rt must be handled identically to ai_activity — "
        "salient.append(data), not salient.append({'source': source, 'data': data}). "
        "The current else-branch wraps the dict; fix by adding ai_activity_rt to "
        "the elif source == 'ai_activity' condition (DOD-28)."
    )
    assert item.get("cloud_mcp_egress") == 1, (
        f"cloud_mcp_egress={item.get('cloud_mcp_egress')!r} in result item, expected 1."
    )


def test_analyzer_excludes_ai_activity_rt_events_with_no_risk_flags():
    """build_analyze_payload excludes ai_activity_rt events where all risk flags are 0.

    DoD trace: DOD-28 — ai_activity_rt must behave IDENTICALLY to ai_activity.
    The ai_activity branch filters out events with no risk flags set. The same
    filter must apply to ai_activity_rt. An unflagged ai_activity_rt event (a
    benign Read of a normal file) must NOT appear in the analysis payload.

    Current behavior (else-branch): always passes ai_activity_rt through, regardless
    of risk flags. This creates false-positive LLM analysis calls for routine reads.

    Fails pre-implementation: AssertionError (result has 1 item instead of 0 because
    the else-branch does not filter by risk flags).
    """
    analyzer = _import_analyzer()

    events = [{
        "source": "ai_activity_rt",
        "event_type": "tool_use",
        "data": json.dumps({
            "tool_name": "Read",
            "target_type": "file_path",
            "target_value": "/home/user/notes.txt",
            "cloud_mcp_egress": 0,
            "secrets_path": 0,
            "subagent_spawn": 0,
            "network_command": 0,
        }),
    }]

    result = analyzer.build_analyze_payload(events)

    assert len(result) == 0, (
        f"Expected 0 salient events for unflagged ai_activity_rt, got {len(result)}: {result!r}. "
        "ai_activity_rt events with no risk flags must be filtered out exactly like "
        "ai_activity events — the filter is part of the ai_activity_rt behavior contract "
        "(DOD-28). The current else-branch skips this filter."
    )

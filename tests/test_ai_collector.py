"""
test_ai_collector.py — TDD tests for Bastion AI-activity pillar (Spec #227).
Extended with classify.py refactor tests (Spec #251).

DoD coverage:
  test_parse_tool_use_bash_network_command      -> DOD-2, DOD-8
  test_parse_tool_use_read_secrets_path         -> DOD-2, DOD-8
  test_parse_tool_use_agent_subagent_spawn      -> DOD-2, DOD-8, DOD-10
  test_parse_tool_use_cloud_mcp_egress          -> DOD-2, DOD-8, DOD-9
  test_parse_tool_use_no_risk_flags_by_default  -> DOD-2 (negative case)
  test_parse_tool_use_returns_empty_for_no_tool_use_blocks -> DOD-2
  test_target_value_truncated_to_512            -> DOD-12 (privacy)
  test_data_json_size_stays_under_4096          -> DOD-11 (privacy)
  test_collect_ai_activity_writes_events_to_db  -> DOD-1, DOD-7, DOD-23
  test_collect_returns_count_of_written_events  -> DOD-1
  test_watermark_advances_on_second_pass        -> DOD-22
  test_watermark_prevents_reprocessing          -> DOD-22

  Spec #251 (classify.py refactor):
  test_classify_module_has_classify_tool_event_function       -> DOD-3
  test_classify_module_has_four_classification_constants      -> DOD-4
  test_ai_collector_does_not_define_constants_at_module_level -> DOD-5
  test_ai_collector_has_import_from_classify_module           -> DOD-6

All tests MUST FAIL before ai_collector.py exists (ModuleNotFoundError or ImportError).

Key invariants:
  - target_value is always <= 512 characters (DOD-12)
  - serialized data JSON is always <= 4096 bytes (DOD-11)
  - second pass on unchanged file writes 0 new events (DOD-22)
  - cloud MCP egress (mcp__claude_ai_*) must set cloud_mcp_egress=1 (DOD-9)
  - secrets paths (.env, .ssh, etc.) must set secrets_path=1 (privacy sentinel)
  - subagent spawns (Agent tool) must set subagent_spawn=1 (DOD-10)
  - bash commands with curl/wget/nc/ssh/scp must set network_command=1
"""

import json
import re
import sqlite3
import sys
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Module import helper
# ---------------------------------------------------------------------------

def _import_ai_collector():
    """Import ai_collector module from bastion repo.

    Raises ModuleNotFoundError if ai_collector.py is absent — expected in
    TDD red state.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "ai_collector":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import ai_collector
    return ai_collector


def _import_db():
    """Import db module from bastion repo."""
    for mod_name in list(sys.modules.keys()):
        if mod_name == "db":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import db
    return db


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_bastion_db(tmp_path):
    """Isolated bastion.db in tmp_path with correct schema.

    Does NOT write to the production bastion.db.
    """
    import os
    os.environ["BASTION_BASE_DIR"] = str(tmp_path)
    db = _import_db()
    db_path = tmp_path / "bastion.db"
    db.init_bastion_db(db_path)
    yield db_path
    for mod_name in list(sys.modules.keys()):
        if mod_name in ("db", "ai_collector"):
            del sys.modules[mod_name]


@pytest.fixture
def tmp_projects_dir(tmp_path):
    """Isolated projects directory with synthetic .jsonl files.

    Returns (projects_dir, jsonl_file) tuple.
    """
    proj_dir = tmp_path / ".claude" / "projects" / "test-project"
    proj_dir.mkdir(parents=True)
    return proj_dir


# ---------------------------------------------------------------------------
# Helpers: build synthetic assistant records
# ---------------------------------------------------------------------------

def _make_assistant_record(tool_uses: list[dict], session_id: str = "sess-test",
                            cwd: str = "/home/user", uuid: str = "uuid-test",
                            timestamp: str = "2026-06-22T12:00:00.000Z") -> dict:
    """Build a synthetic assistant-type JSONL record with given tool_use blocks.

    Matches the confirmed transcript format from the plan reconnaissance.
    """
    content = []
    for tu in tool_uses:
        content.append({
            "type": "tool_use",
            "id": f"toolu_{tu['name']}",
            "name": tu["name"],
            "input": tu.get("input", {}),
        })
    return {
        "type": "assistant",
        "sessionId": session_id,
        "cwd": cwd,
        "uuid": uuid,
        "timestamp": timestamp,
        "message": {
            "role": "assistant",
            "content": content,
        },
    }


def _make_jsonl_file(path: Path, records: list[dict]) -> None:
    """Write records as one JSON object per line to path."""
    lines = [json.dumps(rec) for rec in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# _parse_tool_use_record tests (DOD-2)
# ---------------------------------------------------------------------------

def test_parse_tool_use_bash_network_command():
    """_parse_tool_use_record sets network_command=1 for Bash tool with curl command.

    DoD trace: DOD-2 (_parse_tool_use_record exists), DOD-8 (data has risk flags).
    The core behavioral contract: any Bash invocation containing curl/wget/nc/ssh/scp
    is a network command and must be flagged.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Bash", "input": {"command": "curl https://example.com/data.json -o /tmp/data.json"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1, (
        f"Expected 1 event from a single Bash tool_use block, got {len(events)}. "
        "Each tool_use block must produce exactly one event dict."
    )
    event = events[0]
    assert event.get("network_command") == 1, (
        f"network_command={event.get('network_command')!r} for a Bash+curl record. "
        "Expected 1. Any Bash command containing 'curl' must set network_command=1."
    )
    assert event.get("tool_name") == "Bash", (
        f"tool_name={event.get('tool_name')!r}, expected 'Bash'."
    )


def test_parse_tool_use_read_secrets_path():
    """_parse_tool_use_record sets secrets_path=1 for Read tool on a .env file.

    DoD trace: DOD-2, DOD-8.
    Reading a .env file is a secrets-path access — must be flagged regardless of
    whether the read succeeded. The flag is based on the path pattern, not the
    file contents.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Read", "input": {"file_path": "/home/user/dev/myapp/.env"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1, (
        f"Expected 1 event for a Read tool_use block, got {len(events)}."
    )
    event = events[0]
    assert event.get("secrets_path") == 1, (
        f"secrets_path={event.get('secrets_path')!r} for Read of '.env' path. "
        "Expected 1. File paths matching .env must set secrets_path=1."
    )
    assert event.get("target_value") == "/home/user/dev/myapp/.env", (
        f"target_value={event.get('target_value')!r}. "
        "Expected the file_path for a Read tool."
    )


def test_parse_tool_use_agent_subagent_spawn():
    """subagent_spawn flags UNKNOWN subagent types, not the known internal roster.

    DoD trace: DOD-2, DOD-8, DOD-10 (revised 2026-06-28, #335 de-noise).
    Spawning a known internal agent (implementer, auditor, …) is normal session
    activity and is NOT a security signal; only an unknown/novel subagent type
    is flagged.
    """
    ai_collector = _import_ai_collector()

    # Known internal subagent — normal activity, must NOT flag.
    known = ai_collector._parse_tool_use_record(_make_assistant_record([
        {"name": "Agent", "input": {"subagent_type": "implementer", "prompt": "Do the thing"}}
    ]))
    assert len(known) == 1, f"Expected 1 event, got {len(known)}."
    assert known[0].get("subagent_spawn") == 0, (
        f"subagent_spawn={known[0].get('subagent_spawn')!r} for a known internal "
        "subagent; expected 0 (normal session activity, #335)."
    )
    assert known[0].get("tool_name") == "Agent", (
        f"tool_name={known[0].get('tool_name')!r}, expected 'Agent'."
    )

    # Unknown / novel subagent type — still a signal, must flag.
    unknown = ai_collector._parse_tool_use_record(_make_assistant_record([
        {"name": "Agent", "input": {"subagent_type": "exfil-helper", "prompt": "..."}}
    ]))
    assert len(unknown) == 1, f"Expected 1 event, got {len(unknown)}."
    assert unknown[0].get("subagent_spawn") == 1, (
        f"subagent_spawn={unknown[0].get('subagent_spawn')!r} for an unknown "
        "subagent type; expected 1 (novel subagent types still flag)."
    )


def test_parse_tool_use_cloud_mcp_egress():
    """_parse_tool_use_record sets cloud_mcp_egress=1 for mcp__claude_ai_* tool.

    DoD trace: DOD-2, DOD-8, DOD-9.
    The Notion MCP tool (mcp__claude_ai_Notion__notion-search) was confirmed in the
    live corpus. Any tool name starting with mcp__claude_ai_ or mcp__claude_ is a
    cloud MCP egress event.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "mcp__claude_ai_Notion__notion-search", "input": {"query": "project notes"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1, (
        f"Expected 1 event for mcp__claude_ai_Notion__notion-search, got {len(events)}."
    )
    event = events[0]
    assert event.get("cloud_mcp_egress") == 1, (
        f"cloud_mcp_egress={event.get('cloud_mcp_egress')!r} for mcp__claude_ai_* tool. "
        "Expected 1. mcp__claude_ai_ prefix indicates cloud MCP egress."
    )
    assert event.get("tool_name") == "mcp__claude_ai_Notion__notion-search", (
        f"tool_name={event.get('tool_name')!r}."
    )


def test_parse_tool_use_no_risk_flags_by_default():
    """_parse_tool_use_record sets all risk flags to 0 for a benign Bash command.

    DoD trace: DOD-2 (negative case — flags must not false-positive).
    A simple echo command must not trigger any risk flags.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Bash", "input": {"command": "echo hello world"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    assert event.get("cloud_mcp_egress") == 0, (
        f"cloud_mcp_egress={event.get('cloud_mcp_egress')!r} for echo command. "
        "Expected 0 — no cloud MCP in a plain echo."
    )
    assert event.get("secrets_path") == 0, (
        f"secrets_path={event.get('secrets_path')!r} for echo command. "
        "Expected 0 — no secrets path accessed."
    )
    assert event.get("subagent_spawn") == 0, (
        f"subagent_spawn={event.get('subagent_spawn')!r} for echo command. "
        "Expected 0 — Bash is not a subagent spawn."
    )
    assert event.get("network_command") == 0, (
        f"network_command={event.get('network_command')!r} for echo command. "
        "Expected 0 — echo does not make network calls."
    )


def test_parse_tool_use_returns_empty_for_no_tool_use_blocks():
    """_parse_tool_use_record returns [] for an assistant record with no tool_use content.

    DoD trace: DOD-2.
    Most assistant records are text responses. They must produce zero events.
    Returning a non-empty list for a text-only response would flood the DB.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = {
        "type": "assistant",
        "sessionId": "sess-text-only",
        "cwd": "/home/user",
        "uuid": "uuid-text-only",
        "timestamp": "2026-06-22T12:00:00.000Z",
        "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Here is my analysis of the situation."}
            ],
        },
    }

    events = ai_collector._parse_tool_use_record(record)

    assert events == [], (
        f"Expected [] for a text-only assistant record, got {events!r}. "
        "Records without tool_use blocks must produce no events."
    )


def test_parse_tool_use_write_secrets_path_dotenv():
    """_parse_tool_use_record sets secrets_path=1 for Write tool on a .env file.

    DoD trace: DOD-2.
    The secrets_path flag applies to Read, Write, and Edit tools.
    Writing a .env is just as sensitive as reading one.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Write", "input": {"file_path": "/home/user/dev/service/.env", "content": "SECRET=abc"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    assert event.get("secrets_path") == 1, (
        f"secrets_path={event.get('secrets_path')!r} for Write to .env. "
        "Write to a secrets path must set secrets_path=1."
    )


def test_parse_tool_use_ssh_dir_is_secrets_path():
    """_parse_tool_use_record sets secrets_path=1 for Read of a .ssh directory file.

    DoD trace: DOD-2.
    SSH key files (e.g. ~/.ssh/id_rsa) must be flagged as secrets_path accesses.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Read", "input": {"file_path": "/home/user/.ssh/id_rsa"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    assert event.get("secrets_path") == 1, (
        f"secrets_path={event.get('secrets_path')!r} for Read of .ssh/id_rsa. "
        "Expected 1 — SSH key files are secrets paths."
    )


def test_parse_tool_use_bash_wget_network_command():
    """_parse_tool_use_record sets network_command=1 for Bash+wget.

    DoD trace: DOD-2, DOD-8.
    wget is in the network command set alongside curl/nc/ssh/scp.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record([
        {"name": "Bash", "input": {"command": "wget -q https://releases.example.com/v1.0.tar.gz"}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    assert event.get("network_command") == 1, (
        f"network_command={event.get('network_command')!r} for Bash+wget. "
        "Expected 1."
    )


def test_parse_tool_use_event_has_required_fields():
    """Each event dict from _parse_tool_use_record has all required fields.

    DoD trace: DOD-2, DOD-8.
    The event dict must include tool_name, target_type, target_value, and all four
    risk flags plus session_id, cwd, uuid, timestamp.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    record = _make_assistant_record(
        [{"name": "Bash", "input": {"command": "ls -la"}}],
        session_id="sess-fields-test",
        cwd="/home/user/project",
        uuid="uuid-fields-test",
        timestamp="2026-06-22T10:00:00.000Z",
    )

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]

    required_fields = [
        "tool_name", "target_type", "target_value",
        "cloud_mcp_egress", "secrets_path", "subagent_spawn", "network_command",
        "session_id", "cwd", "uuid", "timestamp",
    ]
    for field in required_fields:
        assert field in event, (
            f"Event dict missing required field '{field}'. "
            f"Got keys: {list(event.keys())}"
        )

    assert event["session_id"] == "sess-fields-test", (
        f"session_id={event['session_id']!r}, expected 'sess-fields-test'."
    )
    assert event["cwd"] == "/home/user/project", (
        f"cwd={event['cwd']!r}."
    )


# ---------------------------------------------------------------------------
# Privacy cap tests (DOD-11, DOD-12)
# ---------------------------------------------------------------------------

def test_target_value_truncated_to_512():
    """target_value in event dict is at most 512 characters even for huge inputs.

    DoD trace: DOD-12 — no event may have target_value longer than 512 chars.
    Bash commands with large heredocs or long argument lists must be capped.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    long_command = "curl " + "x" * 2000  # 2005 chars total
    record = _make_assistant_record([
        {"name": "Bash", "input": {"command": long_command}}
    ])

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    target_value = event.get("target_value", "")
    assert len(target_value) <= 512, (
        f"target_value has {len(target_value)} chars, expected <= 512. "
        "Privacy cap: target_value must be truncated to 512 chars."
    )


def test_data_json_size_stays_under_4096():
    """Serialized event data JSON is at most 4096 bytes for any input.

    DoD trace: DOD-11 — the data column in the events table must never exceed
    4096 bytes. This tests the second-pass guard: even after target_value is
    capped at 512 chars, if other fields make the JSON larger than 4096, it
    must be re-serialized with a shorter target_value.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    # Use a 512-char command (after truncation, this is the max target_value).
    # The rest of the fields add ~200 bytes overhead. Total should stay <= 4096.
    command_512 = "curl " + "A" * 507  # exactly 512 chars
    record = _make_assistant_record(
        [{"name": "Bash", "input": {"command": command_512}}],
        session_id="s" * 64,  # longer session_id to stress-test total size
        cwd="/home/user/dev/some-project-with-a-long-path/subdir/deep",
        uuid="u" * 36,
        timestamp="2026-06-22T12:00:00.000Z",
    )

    events = ai_collector._parse_tool_use_record(record)

    assert len(events) == 1
    event = events[0]
    serialized = json.dumps(event)
    assert len(serialized) <= 4096, (
        f"Serialized event JSON is {len(serialized)} bytes, expected <= 4096. "
        "The data column cap must be enforced."
    )


# ---------------------------------------------------------------------------
# collect_ai_activity integration tests (DOD-1, DOD-7, DOD-22, DOD-23)
# ---------------------------------------------------------------------------

def test_collect_ai_activity_writes_events_to_db(tmp_bastion_db, tmp_path):
    """collect_ai_activity() writes ai_activity events to the events table.

    DoD trace: DOD-1, DOD-7 (events exist after collection), DOD-23 (source='ai_activity').
    Uses a synthetic .jsonl file; never touches the production bastion.db.

    Forward-only watermark: the first call initializes the watermark at the
    file's current EOF (no retroactive reads). Events are captured only from
    content appended AFTER the first call — matching real daemon behavior.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "test-project"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-abc.jsonl"
    # Write pre-existing content (simulates a file that existed before bastion started)
    pre_records = [
        _make_assistant_record([
            {"name": "Bash", "input": {"command": "echo pre-existing"}}
        ]),
    ]
    _make_jsonl_file(jsonl_file, pre_records)

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # First call: watermark initializes at EOF — pre-existing content is skipped
        n_init = ai_collector.collect_ai_activity(tmp_bastion_db)
        assert n_init == 0, (
            f"First call wrote {n_init} events; forward-only init should skip pre-existing content."
        )

        # Append new records (simulates live session activity after bastion started watching)
        new_records = [
            _make_assistant_record([
                {"name": "Bash", "input": {"command": "echo hello"}}
            ]),
            _make_assistant_record([
                {"name": "Read", "input": {"file_path": "/home/user/file.txt"}}
            ]),
        ]
        with jsonl_file.open("a", encoding="utf-8") as f:
            for rec in new_records:
                f.write(json.dumps(rec) + "\n")

        n = ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    assert n >= 2, (
        f"collect_ai_activity returned {n}, expected >= 2. "
        "Two tool_use records appended after watermark should produce at least 2 events."
    )

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT source, event_type FROM events WHERE source='ai_activity'"
    ).fetchall()
    conn.close()

    assert len(rows) >= 2, (
        f"Found {len(rows)} ai_activity events in DB, expected >= 2. "
        "collect_ai_activity must write events with source='ai_activity'."
    )
    for row in rows:
        assert row[0] == "ai_activity", (
            f"source={row[0]!r}, expected 'ai_activity'. DOD-23."
        )
        assert row[1] == "tool_use", (
            f"event_type={row[1]!r}, expected 'tool_use'."
        )


def test_collect_returns_count_of_written_events(tmp_bastion_db, tmp_path):
    """collect_ai_activity() returns the count of events actually written.

    DoD trace: DOD-1.
    The return value must be a non-negative integer equal to the number of
    rows inserted in this call.

    Forward-only: first call returns 0 (initializes watermark at EOF);
    second call after appending returns >= 1.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "count-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-count.jsonl"
    # Pre-existing file (before bastion starts watching)
    _make_jsonl_file(jsonl_file, [])

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # Initialize watermark at EOF
        n_init = ai_collector.collect_ai_activity(tmp_bastion_db)
        assert isinstance(n_init, int), f"Expected int, got {type(n_init)}"

        # Append one new record after watermark
        new_record = _make_assistant_record([
            {"name": "Agent", "input": {"subagent_type": "tester"}}
        ])
        with jsonl_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(new_record) + "\n")

        n = ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    assert isinstance(n, int), (
        f"collect_ai_activity returned {type(n)}, expected int."
    )
    assert n >= 1, (
        f"collect_ai_activity returned {n}, expected >= 1 for a file with 1 tool_use record "
        "appended after the watermark."
    )


def test_watermark_advances_on_second_pass(tmp_bastion_db, tmp_path):
    """Watermark key for a processed file is stored in settings after collection.

    DoD trace: DOD-22 — watermark keys matching 'ai_wm' must exist after collection.
    The watermark records the byte offset so the second pass knows where to start.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "watermark-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-wm.jsonl"
    records = [
        _make_assistant_record([
            {"name": "Bash", "input": {"command": "ls"}}
        ]),
    ]
    _make_jsonl_file(jsonl_file, records)

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    # After collection, a watermark key must exist in settings for this file.
    conn = sqlite3.connect(str(tmp_bastion_db))
    wm_rows = conn.execute(
        "SELECT key, value FROM settings WHERE key LIKE 'ai_wm%'"
    ).fetchall()
    conn.close()

    assert len(wm_rows) >= 1, (
        f"No 'ai_wm...' key found in settings after collection. "
        "collect_ai_activity must store a watermark per processed file "
        "with key matching 'ai_wm:<hash>' (DOD-22)."
    )

    # Watermark value must be a positive integer (byte offset past the content we read).
    key, value = wm_rows[0]
    assert key.startswith("ai_wm"), (
        f"Watermark key {key!r} does not start with 'ai_wm'."
    )
    offset = int(value)
    assert offset > 0, (
        f"Watermark offset is {offset}, expected > 0 after reading file content."
    )


def test_watermark_prevents_reprocessing(tmp_bastion_db, tmp_path):
    """Second call to collect_ai_activity on unchanged file writes 0 new events.

    DoD trace: DOD-22.
    The watermark is the incremental-tailing mechanism. Re-reading an unchanged
    file must produce zero new events. Without this, the DB floods on every poll.

    Forward-only pattern: first call initializes watermark at EOF (0 events);
    append one record; second call captures it (>= 1 event); third call on the
    unchanged file captures nothing (0 events).

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "idempotent-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-idem.jsonl"
    records = [
        _make_assistant_record([
            {"name": "Read", "input": {"file_path": "/home/user/notes.txt"}}
        ]),
    ]
    _make_jsonl_file(jsonl_file, records)

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # First call: initialize watermark at EOF (forward-only — skips pre-existing)
        n_init = ai_collector.collect_ai_activity(tmp_bastion_db)
        assert n_init == 0, (
            f"First call wrote {n_init} events; expected 0 (forward-only init skips existing)."
        )

        # Append one new record after watermark
        new_record = _make_assistant_record([
            {"name": "Read", "input": {"file_path": "/home/user/notes.txt"}}
        ])
        with jsonl_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(new_record) + "\n")

        n_first = ai_collector.collect_ai_activity(tmp_bastion_db)
        # No further changes
        n_second = ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    assert n_first >= 1, (
        f"Second pass wrote {n_first} events after append, expected >= 1."
    )
    assert n_second == 0, (
        f"Third pass wrote {n_second} events on an unchanged file, expected 0. "
        "Watermark must advance past already-processed content."
    )


def test_collect_picks_up_appended_content(tmp_bastion_db, tmp_path):
    """Second collect() call picks up records appended after the first pass.

    DoD trace: DOD-22 (incremental — new content after watermark is ingested).
    This is the core use case: a live session appends new records and the
    next scheduled poll ingests only the new tail.

    Forward-only pattern: first call initializes watermark at EOF (skips
    pre-existing content); appended content is captured on the next call.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "append-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-append.jsonl"
    # Pre-existing content (before bastion starts watching)
    first_record = _make_assistant_record([
        {"name": "Bash", "input": {"command": "echo pre-existing"}}
    ])
    _make_jsonl_file(jsonl_file, [first_record])

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # First call: initialize watermark at EOF (forward-only)
        n_init = ai_collector.collect_ai_activity(tmp_bastion_db)
        assert n_init == 0, (
            f"Init call wrote {n_init} events; expected 0 (forward-only skips pre-existing)."
        )

        # Append a new record after the watermark (simulates live session activity)
        second_record = _make_assistant_record([
            {"name": "Bash", "input": {"command": "echo appended"}}
        ])
        with jsonl_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(second_record) + "\n")

        n_appended = ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    assert n_appended >= 1, (
        f"Second pass wrote {n_appended} events after appending a new record, expected >= 1. "
        "Watermark must allow reading newly appended content."
    )


# ---------------------------------------------------------------------------
# Event field content tests (data column quality)
# ---------------------------------------------------------------------------

def test_event_data_json_is_parseable(tmp_bastion_db, tmp_path):
    """Every ai_activity event stored in DB has parseable JSON in the data column.

    DoD trace: DOD-8 (data column has risk flag fields).
    Malformed JSON in the data column would break all DoD queries that use
    json.loads() on the stored rows.

    Forward-only pattern: init watermark on empty file, then append content.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "json-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-json.jsonl"
    # Create empty file to initialize watermark at 0 (EOF of an empty file)
    jsonl_file.write_text("")

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # Initialize watermark at EOF=0 for empty file
        ai_collector.collect_ai_activity(tmp_bastion_db)

        # Append the cloud MCP tool_use record after watermark
        mcp_record = _make_assistant_record([
            {"name": "mcp__claude_ai_Notion__notion-fetch", "input": {"url": "https://notion.so/page"}}
        ])
        with jsonl_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(mcp_record) + "\n")

        ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    conn = sqlite3.connect(str(tmp_bastion_db))
    rows = conn.execute(
        "SELECT data FROM events WHERE source='ai_activity'"
    ).fetchall()
    conn.close()

    assert len(rows) >= 1, "No ai_activity events written after append."
    for i, (data_str,) in enumerate(rows):
        try:
            d = json.loads(data_str)
        except json.JSONDecodeError as e:
            pytest.fail(
                f"Event {i} has unparseable JSON in data column: {e}. "
                f"Raw value: {data_str[:200]!r}"
            )
        assert "cloud_mcp_egress" in d, (
            f"Event {i} data missing 'cloud_mcp_egress' key. "
            f"All ai_activity events must have risk flag fields. Keys: {list(d.keys())}"
        )
        # The Notion MCP tool must be flagged.
        assert d.get("cloud_mcp_egress") == 1, (
            f"cloud_mcp_egress={d.get('cloud_mcp_egress')!r} for mcp__claude_ai_Notion__notion-fetch. "
            "Expected 1."
        )


def test_localhost_curl_not_flagged_as_network_command():
    """A Bash curl to localhost/127.0.0.1 must NOT set network_command=1 (#335 de-noise).

    DoD trace: DOD-335-07, DOD-335-08.
    Curling a local service (http://127.0.0.1:PORT, localhost:PORT, ::1) is not
    network egress — it stays on the loopback interface. Only external destinations
    should flag. The _LOCALHOST_RE pattern in ai_collector suppresses these.

    This test uses a real localhost curl command from the Stalag workflow to ensure
    the de-noise covers the actual observed pattern.
    """
    ai_collector = _import_ai_collector()

    # Direct localhost curl — must not flag
    record_127 = _make_assistant_record([
        {"name": "Bash", "input": {"command": "curl -s http://127.0.0.1:8765/health"}}
    ])
    events_127 = ai_collector._parse_tool_use_record(record_127)
    assert len(events_127) == 1, f"Expected 1 event, got {len(events_127)}"
    assert events_127[0].get("network_command") == 0, (
        f"network_command={events_127[0].get('network_command')!r} for "
        "'curl http://127.0.0.1:8765/health'. Expected 0 — localhost curl is not egress."
    )

    # localhost hostname — must not flag
    record_lh = _make_assistant_record([
        {"name": "Bash", "input": {"command": "curl http://localhost:5007/metrics"}}
    ])
    events_lh = ai_collector._parse_tool_use_record(record_lh)
    assert events_lh[0].get("network_command") == 0, (
        f"network_command={events_lh[0].get('network_command')!r} for 'curl localhost:5007'. "
        "Expected 0 — localhost curl is not egress."
    )

    # External URL still flags (regression guard)
    record_ext = _make_assistant_record([
        {"name": "Bash", "input": {"command": "curl https://api.curseforge.com/v1/mods"}}
    ])
    events_ext = ai_collector._parse_tool_use_record(record_ext)
    assert events_ext[0].get("network_command") == 1, (
        f"network_command={events_ext[0].get('network_command')!r} for external curl. "
        "Expected 1 — external URL must still flag."
    )


def test_collect_skips_non_assistant_records(tmp_bastion_db, tmp_path):
    """collect_ai_activity ignores non-assistant type records in .jsonl files.

    DoD trace: DOD-1 (only tool_use from assistant records matters).
    JSONL files contain user, system, summary, and result records. Only
    assistant records with tool_use blocks should produce events.

    Forward-only pattern: start from empty file, append mixed records.

    Fails pre-implementation: ModuleNotFoundError.
    """
    ai_collector = _import_ai_collector()

    proj_dir = tmp_path / ".claude" / "projects" / "skip-test"
    proj_dir.mkdir(parents=True)

    jsonl_file = proj_dir / "session-skip.jsonl"
    # Empty file — initialize watermark at EOF=0
    jsonl_file.write_text("")

    original_projects_dir = ai_collector._PROJECTS_DIR
    ai_collector._PROJECTS_DIR = tmp_path / ".claude" / "projects"

    try:
        # Initialize watermark at empty EOF
        ai_collector.collect_ai_activity(tmp_bastion_db)

        # Append mixed records including non-assistant ones
        mixed_records = [
            {"type": "user", "message": {"role": "user", "content": "hello"}},
            {"type": "system", "content": "You are a helpful assistant."},
            {"type": "result", "subtype": "success", "result": "done"},
            _make_assistant_record([
                {"name": "Bash", "input": {"command": "echo only-this"}}
            ]),
        ]
        with jsonl_file.open("a", encoding="utf-8") as f:
            for rec in mixed_records:
                f.write(json.dumps(rec) + "\n")

        n = ai_collector.collect_ai_activity(tmp_bastion_db)
    finally:
        ai_collector._PROJECTS_DIR = original_projects_dir

    # Only the one assistant record with a tool_use block should produce events.
    assert n == 1, (
        f"collect_ai_activity wrote {n} events, expected 1. "
        "Non-assistant records must be skipped. Only the Bash tool_use should produce an event."
    )


# ---------------------------------------------------------------------------
# Spec #251 — classify.py refactor tests (DOD-3, DOD-4, DOD-5, DOD-6)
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


def test_classify_module_has_classify_tool_event_function():
    """classify.py exports a callable classify_tool_event function.

    DoD trace: DOD-3 — grep -c 'def classify_tool_event' classify.py must return >= 1.
    The function is the shared classification entry point used by both the batch
    poller (ai_collector.py) and the real-time hook (bastion-tap.py).

    Fails pre-implementation: ModuleNotFoundError (classify.py does not exist).
    """
    classify = _import_classify()

    assert hasattr(classify, "classify_tool_event"), (
        "classify module does not have a 'classify_tool_event' attribute. "
        "Add 'def classify_tool_event(tool_name, tool_input)' to classify.py (DOD-3)."
    )
    assert callable(classify.classify_tool_event), (
        "classify.classify_tool_event is not callable. "
        "It must be a function, not a constant (DOD-3)."
    )


def test_classify_module_has_four_classification_constants():
    """classify.py contains all four classification constants.

    DoD trace: DOD-4 — grep -c '_CLOUD_MCP_PREFIXES|_SECRETS_RE|_NETWORK_RE|_KNOWN_SUBAGENTS'
    classify.py must return >= 4. After the refactor, these constants live only in
    classify.py so both the batch poller and real-time hook share one definition.

    Fails pre-implementation: ModuleNotFoundError (classify.py does not exist).
    """
    classify = _import_classify()

    assert hasattr(classify, "_CLOUD_MCP_PREFIXES"), (
        "_CLOUD_MCP_PREFIXES not found in classify module. "
        "Move it from ai_collector.py to classify.py (DOD-4)."
    )
    assert hasattr(classify, "_SECRETS_RE"), (
        "_SECRETS_RE not found in classify module. "
        "Move it from ai_collector.py to classify.py (DOD-4)."
    )
    assert hasattr(classify, "_NETWORK_RE"), (
        "_NETWORK_RE not found in classify module. "
        "Move it from ai_collector.py to classify.py (DOD-4)."
    )
    assert hasattr(classify, "_KNOWN_SUBAGENTS"), (
        "_KNOWN_SUBAGENTS not found in classify module. "
        "Move it from ai_collector.py to classify.py (DOD-4)."
    )


def test_ai_collector_does_not_define_constants_at_module_level():
    """After refactor, the four classification constants are not at module level in ai_collector.py.

    DoD trace: DOD-5 — grep -cE '^_CLOUD_MCP_PREFIXES\\s*=|^_SECRETS_RE\\s*=|
    ^_NETWORK_RE\\s*=|^_KNOWN_SUBAGENTS\\s*=' ai_collector.py must return 0.
    After the refactor these constants live only in classify.py and are imported.

    Fails pre-implementation: the constants ARE currently defined at module level in
    ai_collector.py — the regex finds them, len(matches) > 0, assertion fires.
    """
    src = (BASTION_REPO / "ai_collector.py").read_text(encoding="utf-8")
    pattern = re.compile(
        r'^(_CLOUD_MCP_PREFIXES|_SECRETS_RE|_NETWORK_RE|_KNOWN_SUBAGENTS)\s*=',
        re.MULTILINE,
    )
    matches = pattern.findall(src)

    assert len(matches) == 0, (
        f"Found {len(matches)} module-level constant definition(s) in ai_collector.py: "
        f"{matches}. After the classify.py refactor, these constants must be removed "
        "from ai_collector.py and imported from classify.py instead (DOD-5)."
    )


def test_ai_collector_has_import_from_classify_module():
    """After refactor, ai_collector.py contains an import from classify.

    DoD trace: DOD-6 — grep -c 'from classify import|import classify' ai_collector.py
    must return >= 1. The import replaces the inline constant definitions.

    Fails pre-implementation: no classify import exists in ai_collector.py.
    """
    src = (BASTION_REPO / "ai_collector.py").read_text(encoding="utf-8")
    has_classify_import = bool(
        re.search(r'from classify import|import classify', src)
    )

    assert has_classify_import, (
        "No 'from classify import' or 'import classify' statement found in ai_collector.py. "
        "After the refactor, ai_collector.py must import classification logic from "
        "classify.py to satisfy DOD-6."
    )

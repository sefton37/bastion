#!/usr/bin/env python3
"""
classify.py — Shared tool-call classification logic for Bastion.

Single truth source for all four Bastion risk flags and the target-type
dispatch logic. Both the batch poller (ai_collector.py) and the real-time
hook (~/.claude/hooks/bastion-tap.py) import from here so the two paths
can never diverge in their threat model.

DOD-3: def classify_tool_event
DOD-4: _CLOUD_MCP_PREFIXES, _SECRETS_RE, _NETWORK_RE, _KNOWN_SUBAGENTS defined here
DOD-26: importing from here guarantees poller + hook agree on all four flags
"""

import re

# ---------------------------------------------------------------------------
# Classification constants (DOD-4 — all four must be present in this module)
# ---------------------------------------------------------------------------

# Pattern matching secrets-path file accesses (case-insensitive)
_SECRETS_RE = re.compile(r'(\.env\b|/\.ssh/|credentials|\.pem\b|\.key\b)', re.IGNORECASE)

# Pattern matching network commands in Bash invocations
_NETWORK_RE = re.compile(r'\b(curl|wget|nc|ssh|scp)\b')

# Tool name prefixes that indicate cloud MCP egress
_CLOUD_MCP_PREFIXES = ('mcp__claude_ai_', 'mcp__claude_')

# Loopback / self-referential targets that are NOT network egress (#335 de-noise)
_LOCALHOST_RE = re.compile(r'(127\.0\.0\.1|localhost|::1|\b0\.0\.0\.0\b)')

# Known internal subagent types — spawning these is normal session activity,
# not a security signal. Unknown/novel subagent types still flag. (#335 de-noise)
_KNOWN_SUBAGENTS = frozenset({
    "product-owner", "planner", "implementer", "tester", "verifier", "auditor",
    "scout", "ops", "git-ops", "security-scanner", "state-fidelity", "debugger",
    "Explore", "Plan", "general-purpose", "claude",
})

# Privacy cap applied to target_value before storing or spooling
_TARGET_VALUE_MAXLEN = 512


def classify_tool_event(tool_name: str, tool_input: dict) -> dict:
    """Classify one tool call into target_type/target_value and four risk flags.

    Shared by ai_collector.py (batch poller) and bastion-tap.py (real-time hook)
    so both sources produce identical risk-flag values for the same tool call.

    Args:
        tool_name:  The Claude Code tool name string (e.g. "Bash", "Read",
                    "mcp__claude_ai_Notion__notion-search").
        tool_input: The tool's input dict (e.g. {"command": "curl ..."}).

    Returns:
        dict with keys:
          target_type      — "bash" | "file_path" | "subagent" | "url" | "mcp" | "other"
          target_value     — capped at _TARGET_VALUE_MAXLEN (512) chars
          cloud_mcp_egress — 0 or 1
          secrets_path     — 0 or 1
          subagent_spawn   — 0 or 1
          network_command  — 0 or 1

    DOD-3: this function name (def classify_tool_event) must appear in classify.py
    DOD-26: logic is byte-for-byte equivalent to ai_collector._parse_tool_use_record
    """
    inp = tool_input or {}

    # Derive target_type and raw target_value from the tool name.
    # Must match the dispatch table in ai_collector._parse_tool_use_record exactly.
    if tool_name == "Bash":
        target_type = "bash"
        raw_value = inp.get("command", "")
    elif tool_name in ("Read", "Write", "Edit"):
        target_type = "file_path"
        raw_value = inp.get("file_path", "")
    elif tool_name in ("Agent", "Task", "TaskCreate"):
        target_type = "subagent"
        raw_value = inp.get("subagent_type", "")
    elif tool_name == "WebFetch":
        target_type = "url"
        raw_value = inp.get("url", "")
    elif tool_name == "WebSearch":
        target_type = "url"
        raw_value = inp.get("query", "")
    elif tool_name.startswith("mcp__"):
        target_type = "mcp"
        raw_value = tool_name
    else:
        target_type = "other"
        raw_value = ""

    # Privacy cap: target_value <= 512 chars
    target_value: str = str(raw_value)[:_TARGET_VALUE_MAXLEN]

    # Four risk flags (0 or 1 each) — same formulas as ai_collector
    cloud_mcp_egress = int(
        any(tool_name.startswith(pfx) for pfx in _CLOUD_MCP_PREFIXES)
    )
    secrets_path = int(
        target_type == "file_path" and bool(_SECRETS_RE.search(target_value))
    )
    # Known internal subagents are normal session activity; only flag
    # unknown/novel subagent types (empty type = Todo Task, not a spawn). (#335)
    subagent_spawn = int(
        tool_name in ("Agent", "Task", "TaskCreate")
        and bool(target_value)
        and target_value not in _KNOWN_SUBAGENTS
    )
    # Loopback/self curls are not egress; only flag network commands aimed at
    # a non-localhost destination. (#335)
    network_command = int(
        target_type == "bash"
        and bool(_NETWORK_RE.search(target_value))
        and not _LOCALHOST_RE.search(target_value)
    )

    return {
        "target_type": target_type,
        "target_value": target_value,
        "cloud_mcp_egress": cloud_mcp_egress,
        "secrets_path": secrets_path,
        "subagent_spawn": subagent_spawn,
        "network_command": network_command,
    }

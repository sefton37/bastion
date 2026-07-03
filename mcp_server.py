#!/usr/bin/env python3
"""
mcp_server.py — Bastion MCP server.

Exposes Bastion tools to Claude Code via stdio transport.
Queries bastion.db directly for reads.

Usage (Claude Code invokes this via mcpServers config):
    python3 ~/dev/bastion/mcp_server.py

DOD-37: bastion_status tool
DOD-38: bastion_recent tool
"""

import functools
import json
import os
import sqlite3
import time as _time
import urllib.error
import urllib.request
from pathlib import Path

try:
    from mcp.server.fastmcp import FastMCP as _FastMCP
    _MCP_AVAILABLE = True
except ImportError:
    _FastMCP = None  # type: ignore[assignment,misc]
    _MCP_AVAILABLE = False

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

BASE_DIR = Path(os.environ.get("BASTION_BASE_DIR", Path.home() / "dev" / "bastion"))
BASTION_DB = BASE_DIR / "bastion.db"
ARCHIVE_DB = BASE_DIR / "bastion-archive.db"
DAEMON_URL = os.environ.get("BASTION_DAEMON_URL", "http://127.0.0.1:5007")


# ---------------------------------------------------------------------------
# Logging wrapper — applied to all tools after definition
# ---------------------------------------------------------------------------

def _logged(fn):
    """Wrap a tool handler to time the call and handle errors gracefully."""
    @functools.wraps(fn)
    def _wrapper(*args, **kwargs):
        t0 = _time.monotonic()
        try:
            result = fn(*args, **kwargs)
            return result
        except Exception as exc:
            return json.dumps({"error": str(exc)})
        finally:
            elapsed_ms = (_time.monotonic() - t0) * 1000.0
            # log to stderr so it doesn't corrupt MCP stdio transport
            import sys
            print(f"[bastion mcp] {fn.__name__} completed in {elapsed_ms:.1f}ms",
                  file=sys.stderr, flush=True)
    return _wrapper


if _MCP_AVAILABLE:
    mcp_server = _FastMCP(
        name="bastion",
        instructions=(
            "Bastion — resident security intelligence for this host. "
            "Query port-map events and security findings."
        ),
    )
else:
    mcp_server = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------------

def _ro_conn(db_path: Path) -> sqlite3.Connection:
    """Open a database read-only."""
    if not db_path.exists():
        raise FileNotFoundError(f"Database not found at {db_path}")
    uri = f"file:{db_path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

def bastion_status() -> str:
    """Get Bastion daemon status and event counts.

    Returns a JSON dict with:
      - events_total: count of events in bastion.db
      - last_collection: timestamp of most recent port_map_collector event
      - findings_total: count of findings in bastion-archive.db
      - daemon_status: 'up' or 'down'

    DOD-37: bastion_status tool
    """
    status = {}

    # Query bastion.db for event stats
    try:
        conn = _ro_conn(BASTION_DB)
        n_events = conn.execute("SELECT COUNT(*) as c FROM events").fetchone()["c"]
        status["events_total"] = n_events

        last_row = conn.execute(
            "SELECT collected_at FROM events WHERE source='port_map_collector' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        status["last_collection"] = last_row["collected_at"] if last_row else None
        conn.close()
    except Exception as exc:
        status["events_total"] = None
        status["last_collection"] = None
        status["events_error"] = str(exc)

    # Query archive.db for findings stats
    try:
        conn = _ro_conn(ARCHIVE_DB)
        n_findings = conn.execute("SELECT COUNT(*) as c FROM findings").fetchone()["c"]
        status["findings_total"] = n_findings
        conn.close()
    except Exception as exc:
        status["findings_total"] = None
        status["findings_error"] = str(exc)

    # Check daemon health endpoint
    try:
        req = urllib.request.Request(f"{DAEMON_URL}/health", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            health_data = json.loads(resp.read().decode("utf-8"))
            status["daemon_status"] = "up"
            status["daemon_health"] = health_data
    except (urllib.error.URLError, OSError):
        status["daemon_status"] = "down"

    return json.dumps(status, indent=2)


def bastion_recent(limit: int = 20) -> str:
    """Get the most recent Bastion findings from bastion-archive.db.

    Returns the most recent N constitution-bound findings, including
    observation, evidence, confidence, severity, recommendation, model_tag,
    and prompt_template_version. These are the real analysis results produced
    by the analyzer job, not raw collector events.

    Args:
        limit: maximum number of findings to return (default 20)

    Returns:
        JSON object with 'findings' array and 'count', ordered by created_at DESC

    DOD-38: bastion_recent tool
    DOD-45: returns findings from bastion-archive.db (not raw events)
    """
    try:
        conn = _ro_conn(ARCHIVE_DB)
        rows = conn.execute(
            """
            SELECT id, observation, evidence, basis, confidence, severity,
                   matches_baseline, recommendation,
                   prompt_template_version, model_tag,
                   finding_error, created_at
            FROM findings
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (min(limit, 200),),
        ).fetchall()
        conn.close()
        result = [dict(row) for row in rows]
        return json.dumps({"findings": result, "count": len(result)}, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "findings": [], "count": 0})


def bastion_ai_activity(risk_flag: str = "") -> str:
    """Query recent AI-activity events from bastion.db.

    Returns the most recent 200 ai_activity events collected from Claude Code
    transcripts. Optionally filter to only events where a specific risk flag
    is set.

    Args:
        risk_flag: optional filter — one of 'cloud_mcp_egress', 'secrets_path',
                   'subagent_spawn', or 'network_command'. Empty string = return all.

    Returns:
        JSON object with 'events' array and 'count' integer.

    DOD-4: bastion_ai_activity tool defined in mcp_server.py
    DOD-14: returns JSON with 'events' and 'count' keys
    """
    try:
        conn = _ro_conn(BASTION_DB)
        rows = conn.execute(
            "SELECT id, data, collected_at FROM events "
            "WHERE source='ai_activity' ORDER BY id DESC LIMIT 200"
        ).fetchall()
        conn.close()

        events = []
        for row in rows:
            try:
                d = json.loads(row[1])
                d["id"] = row[0]
                d["collected_at"] = row[2]
                if risk_flag:
                    if d.get(risk_flag) != 1:
                        continue
                events.append(d)
            except Exception:
                pass
        return json.dumps({"events": events, "count": len(events)}, indent=2)
    except Exception as exc:
        return json.dumps({"error": str(exc), "events": [], "count": 0})


# ---------------------------------------------------------------------------
# Apply logging wrapper + register all tools with FastMCP (when mcp available)
# ---------------------------------------------------------------------------
import sys as _sys
_current_module = _sys.modules[__name__]
for _tool_fn in (bastion_status, bastion_recent, bastion_ai_activity):
    _wrapped = _logged(_tool_fn)
    if _MCP_AVAILABLE and mcp_server is not None:
        mcp_server.tool()(_wrapped)
    setattr(_current_module, _tool_fn.__name__, _wrapped)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if not _MCP_AVAILABLE or mcp_server is None:
        raise RuntimeError("mcp package not available — run via .venv/bin/python3")
    mcp_server.run(transport="stdio")

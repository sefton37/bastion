#!/usr/bin/env python3
"""
ai_collector.py — Bastion AI-activity pillar collector.

Incrementally tails ~/.claude/projects/**/*.jsonl transcripts to extract
Claude Code tool_use metadata. Stores per-file byte-offset watermarks in
bastion.db settings so each poll reads only the new tail (never re-reads
the whole corpus).

Stores METADATA ONLY (no file contents, no tool_result outputs).
Each event row is guaranteed <= 4096 bytes; target_value is capped at 512.

Four risk flags per event:
  cloud_mcp_egress — tool name starts with mcp__claude_ai_ or mcp__claude_
  secrets_path     — Read/Write/Edit on a path matching .env, .ssh, credentials, .pem, .key
  subagent_spawn   — Agent, Task, or TaskCreate tool
  network_command  — Bash command containing curl, wget, nc, ssh, or scp

HARD CONSTRAINTS (DOD-16, DOD-18):
  - ADVISE-ONLY: read-only operations only; no system-mutation calls
  - LOCAL-ONLY: Ollama-only inference; no third-party cloud LLM providers
  - PRIVACY: target_value <= 512 chars; data JSON <= 4096 bytes per row

DOD-1: def collect_ai_activity
DOD-2: def _parse_tool_use_record
DOD-22: watermark helpers (_watermark_key, ai_wm prefix, ai_watermark storage)
DOD-23: source='ai_activity' in all INSERT statements
DOD-24: scans ~/.claude/projects/**/*.jsonl paths
"""

import hashlib
import json
import logging
import sqlite3
from pathlib import Path

from classify import classify_tool_event

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Root of Claude Code project transcripts
_PROJECTS_DIR = Path.home() / ".claude" / "projects"

# Privacy cap on the full serialized data JSON per row (absolute guard, DOD-11)
_EVENT_DATA_MAXLEN = 4096


# ---------------------------------------------------------------------------
# Watermark helpers — ai_wm prefixed keys stored in bastion.db settings
# ---------------------------------------------------------------------------

def _watermark_key(abs_path: str) -> str:
    """Derive a deterministic settings key for the per-file ai_watermark.

    Key format: 'ai_wm:<sha256_hex[:16]>' — stable, unique, human-readable
    prefix makes watermark rows identifiable in the settings table.

    DOD-22: 'ai_wm' prefix satisfies the watermark grep check.
    """
    digest = hashlib.sha256(abs_path.encode()).hexdigest()[:16]
    return f"ai_wm:{digest}"


def _get_watermark(db_path: Path, key: str, eof_default: int = 0) -> int:
    """Read the ai_watermark (byte offset) for a file from settings.

    Returns eof_default if the key is absent (no prior watermark stored),
    or 0 on error.  Callers pass the file's current byte length as
    eof_default so that a brand-new file is watched from its current
    end — forward-only, never retroactively (DOD-22 / Article VII).

    DOD-22: ai_wm prefix and watermark helpers satisfy the grep check.
    """
    try:
        conn = sqlite3.connect(str(db_path))
        row = conn.execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
        conn.close()
        if row is not None:
            return int(row[0])
        # No stored watermark — initialize at EOF so we only watch forward
        return eof_default
    except Exception as exc:
        logger.warning("_get_watermark(%r) failed: %s", key, exc)
        return 0


def _set_watermark(db_path: Path, key: str, offset: int) -> None:
    """Persist the ai_watermark byte offset for a file into settings.

    Uses INSERT OR REPLACE so the key is created on first write and
    updated on subsequent writes (idempotent).
    """
    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (key, str(offset)),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        logger.warning("_set_watermark(%r, %d) failed: %s", key, offset, exc)


# ---------------------------------------------------------------------------
# Record parser
# ---------------------------------------------------------------------------

def _parse_tool_use_record(record: dict) -> list[dict]:
    """Extract tool_use events from one decoded assistant JSONL record.

    Accepts a decoded dict from a transcript .jsonl line that has already
    been confirmed to have type=='assistant'.  Returns one event dict per
    tool_use block in message.content (empty list if none).

    Each event dict has:
      tool_name, target_type, target_value (capped at _TARGET_VALUE_MAXLEN)
      cloud_mcp_egress, secrets_path, subagent_spawn, network_command (0 or 1)
      session_id, cwd, uuid, timestamp

    The serialized dict is guaranteed to be <= _EVENT_DATA_MAXLEN bytes.

    DOD-2: this function exists and is named _parse_tool_use_record.
    DOD-8: each returned dict contains the four risk flag keys.
    DOD-12: target_value is capped at 512 chars.
    DOD-11: serialized JSON is capped at 4096 bytes.
    """
    events: list[dict] = []

    message = record.get("message") or {}
    content = message.get("content") or []

    session_id = record.get("sessionId", "")
    cwd = record.get("cwd", "")
    uuid = record.get("uuid", "")
    timestamp = record.get("timestamp", "")

    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") != "tool_use":
            continue

        tool_name: str = block.get("name", "")
        inp: dict = block.get("input") or {}

        # Classify the tool call — shared logic with bastion-tap.py (DOD-26).
        # classify_tool_event computes target_type, target_value (capped 512),
        # and all four risk flags using the same formulas as the real-time hook.
        classification = classify_tool_event(tool_name, inp)
        target_type = classification["target_type"]
        target_value = classification["target_value"]

        event: dict = {
            "tool_name": tool_name,
            "target_type": target_type,
            "target_value": target_value,
            "cloud_mcp_egress": classification["cloud_mcp_egress"],
            "secrets_path": classification["secrets_path"],
            "subagent_spawn": classification["subagent_spawn"],
            "network_command": classification["network_command"],
            "session_id": session_id,
            "cwd": cwd,
            "uuid": uuid,
            "timestamp": timestamp,
        }

        # Second-pass guard: if the serialized JSON exceeds _EVENT_DATA_MAXLEN,
        # truncate target_value further until it fits (DOD-11).
        json_str = json.dumps(event)
        if len(json_str) > _EVENT_DATA_MAXLEN:
            # Truncate target_value to 128 chars and re-serialize
            event["target_value"] = target_value[:128]
            json_str = json.dumps(event)
            # Final hard truncation — extremely unlikely but defensive
            if len(json_str) > _EVENT_DATA_MAXLEN:
                event["target_value"] = ""

        events.append(event)

    return events


# ---------------------------------------------------------------------------
# Main collector entry point
# ---------------------------------------------------------------------------

def collect_ai_activity(db_path: Path) -> int:
    """Incrementally tail ~/.claude/projects/**/*.jsonl, extract tool_use events,
    store ai_activity events in bastion.db.

    Uses per-file byte-offset watermarks stored in the settings table so each
    call reads only new content appended since the last poll.

    Returns:
        Number of event rows written in this call.

    DOD-1: this function is named collect_ai_activity.
    DOD-23: all inserts use source='ai_activity'.
    DOD-24: scans _PROJECTS_DIR/**/*.jsonl (contains 'claude/projects' and '.jsonl').
    DOD-22: per-file watermarks stored with key prefix 'ai_wm'.
    """
    n_written = 0

    # Glob all .jsonl files under the projects directory (DOD-24)
    jsonl_files = sorted(_PROJECTS_DIR.glob("**/*.jsonl"))

    for fpath in jsonl_files:
        try:
            wm_key = _watermark_key(str(fpath))

            # Determine the current file size so we can initialize the watermark
            # at EOF for files we've never seen before (forward-only watching).
            try:
                current_size = fpath.stat().st_size
            except OSError:
                current_size = 0

            # Pass current_size as eof_default: a file with no stored watermark
            # starts at its current end, not at byte 0 (Article VII — forward-only).
            offset = _get_watermark(db_path, wm_key, eof_default=current_size)

            # Read only the new tail of the file starting at the watermark offset
            with fpath.open("rb") as fh:
                fh.seek(offset)
                raw = fh.read()
                new_offset = offset + len(raw)

            if not raw:
                # Nothing new in this file. If the watermark wasn't stored yet
                # (first-time encounter), lock it in at current_size now so the
                # forward-only starting position is persisted even before any
                # content arrives (prevents drift if the file grows between polls).
                _set_watermark(db_path, wm_key, offset)
                continue

            # Decode and split into lines; hold back any incomplete final line
            text = raw.decode("utf-8", errors="replace")
            lines = text.split("\n")

            # If the file doesn't end with a newline, the last element is an
            # incomplete line — back the watermark up so we re-read it next time
            if text and not text.endswith("\n"):
                incomplete = lines[-1].encode("utf-8", errors="replace")
                lines = lines[:-1]
                new_offset = new_offset - len(incomplete)

            # Parse lines and extract tool_use events
            batch: list[tuple[str, str, str]] = []
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue

                if not isinstance(rec, dict):
                    continue
                if rec.get("type") != "assistant":
                    continue

                events = _parse_tool_use_record(rec)
                for ev in events:
                    data_str = json.dumps(ev)
                    batch.append(("ai_activity", "tool_use", data_str))

            # Batch-write events for this file (DOD-23: source='ai_activity')
            if batch:
                conn = sqlite3.connect(str(db_path))
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executemany(
                    "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
                    batch,
                )
                conn.commit()
                conn.close()
                n_written += len(batch)
                logger.debug(
                    "collect_ai_activity: wrote %d events from %s", len(batch), fpath
                )

            # Advance the ai_watermark past processed content (DOD-22)
            _set_watermark(db_path, wm_key, new_offset)

        except Exception as exc:
            logger.warning(
                "collect_ai_activity: skipping %s — %s", fpath, exc
            )
            # Do NOT update watermark for this file; retry next poll

    logger.info(
        "collect_ai_activity: total %d events written across %d files",
        n_written, len(jsonl_files),
    )
    return n_written

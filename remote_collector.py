#!/usr/bin/env python3
"""
remote_collector.py — Bastion remote-host ingest collector (Spec #255, pull model).

Implements the pull-model remote ingest channel: the local Bastion daemon
periodically GETs a remote spool endpoint over Tailnet and inserts the events
into bastion.db.

PULL MODEL: the daemon initiates outbound connections. This module NEVER binds an
IP address or opens a listening socket. The daemon stays loopback-only (Article X
of the Bastion Constitution).

Public API:
  validate_remote_token(provided, expected) -> bool
      Constant-time token comparison (hmac.compare_digest). Fail-closed on empty args.

  fetch_remote_events(host, endpoint, token, timeout=10) -> list[dict]
      Outbound GET to a remote spool endpoint. Returns [] on any error — never raises.

  ingest_remote_events(db_path, host, raw) -> int
      Validate shape, tag source=remote:<host>, insert into events table.
      Returns count of inserted rows; 0 on empty input or DB error.

DOD-255-1: def fetch_remote_events
DOD-255-2: def ingest_remote_events
DOD-255-3: def validate_remote_token
DOD-255-20: no bind / listen — outbound only, never opens a listening socket
DOD-255-21: hmac.compare_digest for constant-time comparison
"""

import hmac
import json
import logging
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants — ingest hardening (Spec #260)
# ---------------------------------------------------------------------------
_MAX_RESPONSE_BYTES = 1_000_000   # kill-switch for oversized spool bodies
_MAX_BATCH_EVENTS   = 500         # matches the remote spool-agent contract
_MAX_EVENT_TYPE_LEN = 64          # DB column guard
_MAX_DATA_LEN       = 4096        # mirrors _EVENT_DATA_MAXLEN in ai_collector.py


def validate_remote_token(provided: str, expected: str) -> bool:
    """Constant-time token comparison using hmac.compare_digest.

    Prevents timing-oracle attacks that are possible with plain `==` comparison.
    Fail-closed: returns False if either argument is empty or None.

    Args:
        provided: token received from the remote host
        expected: the shared secret configured locally in bastion.db

    Returns:
        True iff provided == expected (byte-level, constant-time).
        False if either arg is empty — fail-closed, never grants on missing config.

    DOD-255-3: def validate_remote_token
    DOD-255-21: uses hmac.compare_digest (constant-time)
    """
    if not provided or not expected:
        return False
    return hmac.compare_digest(
        provided.encode("utf-8"),
        expected.encode("utf-8"),
    )


def fetch_remote_events(
    host: str,
    endpoint: str,
    token: str,
    timeout: int = 10,
) -> list[dict]:
    """Outbound GET to a remote spool endpoint over Tailnet.

    Sends X-Bastion-Token header with the shared secret.
    Returns a list of event dicts on success.
    Returns [] on ANY error (unreachable, timeout, bad JSON, wrong shape).
    NEVER raises — callers iterate multiple hosts; one failure must not abort others.

    This function never binds a local socket or calls listen()/bind().
    It only makes outbound connections via urllib.request.urlopen (DOD-255-20).

    Args:
        host:     bare hostname string (e.g. "winhost") — used only for logging
        endpoint: full spool URL (from settings; e.g. "http://<remote-host>:<port>/spool")
        token:    shared secret sent as X-Bastion-Token header
        timeout:  request timeout in seconds (default 10)

    Returns:
        list of event dicts parsed from the remote JSON response, or [] on error.

    DOD-255-1: def fetch_remote_events
    DOD-255-20: never binds IP / opens listening socket
    """
    try:
        req = urllib.request.Request(
            endpoint,
            headers={"X-Bastion-Token": token},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
        if len(body_bytes) > _MAX_RESPONSE_BYTES:
            logger.warning(
                "fetch_remote_events: %s — response body exceeds %d bytes, discarding (fail-closed)",
                host,
                _MAX_RESPONSE_BYTES,
            )
            return []
        body = body_bytes.decode("utf-8")
        parsed = json.loads(body)
        if not isinstance(parsed, list):
            logger.warning(
                "fetch_remote_events: %s returned non-list type %r",
                host,
                type(parsed).__name__,
            )
            return []
        return [item for item in parsed if isinstance(item, dict)]
    except Exception as exc:
        logger.warning("fetch_remote_events: %s — %s", host, exc)
        return []


def ingest_remote_events(db_path: Path, host: str, raw: list[dict]) -> int:
    """Validate shape of fetched events, tag source=remote:<host>, insert into events table.

    Args:
        db_path: path to bastion.db
        host:    hostname string (e.g. "winhost") — used as the source suffix
        raw:     list of dicts from fetch_remote_events

    Returns:
        Count of rows inserted. 0 on empty input or DB error.

    Shape validation: each item must be a dict. Non-dict items are skipped.
    Source tag: source = "remote:<host>" for every inserted row (DOD-255-10).
    event_type: taken from item.get("event_type", "remote_event")
    data: item.get("data") if present as string, else json.dumps(item)

    DOD-255-2: def ingest_remote_events
    """
    if not raw:
        return 0

    if len(raw) > _MAX_BATCH_EVENTS:
        logger.warning(
            "ingest_remote_events: %s sent %d events, capping at %d (fail-closed)",
            host, len(raw), _MAX_BATCH_EVENTS,
        )
        raw = raw[:_MAX_BATCH_EVENTS]

    source_tag = f"remote:{host}"
    batch: list[tuple[str, str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            logger.warning(
                "ingest_remote_events: skipping non-dict item from %s: %r",
                host,
                type(item).__name__,
            )
            continue
        event_type = str(item.get("event_type", "remote_event"))
        raw_data = item.get("data")
        if raw_data is None:
            data_str = json.dumps(item)
        elif isinstance(raw_data, str):
            data_str = raw_data
        else:
            data_str = json.dumps(raw_data)
        event_type = event_type[:_MAX_EVENT_TYPE_LEN]
        data_str = data_str[:_MAX_DATA_LEN]
        batch.append((source_tag, event_type, data_str))

    if not batch:
        return 0

    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executemany(
            "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
            batch,
        )
        conn.commit()
        conn.close()
        logger.info(
            "ingest_remote_events: inserted %d event(s) from %s",
            len(batch),
            host,
        )
        return len(batch)
    except Exception as exc:
        logger.error("ingest_remote_events: DB write failed for %s: %s", host, exc)
        return 0

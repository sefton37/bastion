#!/usr/bin/env python3
"""
writer.py — Bastion write protocol client.

Posts event payload to the Bastion daemon's POST /findings endpoint.
CLI tool and importable library.

Usage:
    python3 writer.py --payload '<json array>'
    python3 writer.py --payload '<json>' --endpoint http://127.0.0.1:5002/findings

Exit codes:
    0 — HTTP 200 received
    1 — any failure: connection refused, HTTP error, or JSON parse error

DOD-17: def write_finding
DOD-18: stdlib only — no third-party imports anywhere in this file
DOD-19: on URLError (daemon down), writes fallback to BASTION_QUEUE_DIR

STDLIB ONLY: json, os, sys, urllib, pathlib, datetime, argparse — all stdlib.
Do not add any third-party imports to this file.
"""

from argparse import ArgumentParser
from datetime import datetime, timezone
from json import dumps as _json_dumps, loads as _json_loads, JSONDecodeError
from os import environ as _environ
from pathlib import Path
from sys import exit as _sys_exit, stderr as _stderr
from urllib import error as _url_error, request as _url_request

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEFAULT_ENDPOINT = "http://127.0.0.1:5002/findings"
_QUEUE_DIR_ENV_VAR = "BASTION_QUEUE_DIR"
_DEFAULT_QUEUE_DIR = Path.home() / ".bastion-queue"


def _get_queue_dir() -> Path:
    """Return the queue directory path, from env or default."""
    return Path(_environ.get(_QUEUE_DIR_ENV_VAR, str(_DEFAULT_QUEUE_DIR)))


def _write_queue_fallback(payload: list, queue_dir: Path) -> Path:
    """Write payload to a timestamped JSON file in queue_dir.

    Creates queue_dir if it does not exist. Returns the path written.
    """
    queue_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    fallback_path = queue_dir / f"{ts}.json"
    fallback_path.write_text(_json_dumps(payload, indent=2), encoding="utf-8")
    return fallback_path


def write_finding(payload: list, endpoint: str = _DEFAULT_ENDPOINT) -> dict:
    """POST payload to the Bastion daemon's findings endpoint.

    On URLError (daemon down), writes the payload to BASTION_QUEUE_DIR
    and returns an error dict (does not re-raise).

    Args:
        payload: list of event/finding dicts
        endpoint: full URL of the findings endpoint

    Returns:
        dict from daemon response on success, or error dict on failure

    DOD-17: def write_finding
    DOD-18: no third-party imports used in this function
    DOD-19: fallback to ~/.bastion-queue/ on URLError
    """
    if not isinstance(payload, list):
        return {"error": "payload must be a list"}

    body = _json_dumps(payload).encode("utf-8")
    req = _url_request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with _url_request.urlopen(req, timeout=10) as resp:
            return _json_loads(resp.read().decode("utf-8"))
    except _url_error.URLError as exc:
        # Daemon down — write fallback queue file
        queue_dir = _get_queue_dir()
        try:
            fallback_path = _write_queue_fallback(payload, queue_dir)
            print(
                f"Daemon unreachable — payload written to {fallback_path}",
                file=_stderr,
            )
        except Exception as fallback_exc:
            print(
                f"error: daemon unreachable and fallback failed: {fallback_exc}",
                file=_stderr,
            )
        return {"error": f"connection error: {exc}", "queued": True}
    except _url_error.HTTPError as exc:
        body_text = ""
        try:
            body_text = exc.read().decode("utf-8")
        except Exception:
            pass
        return {"error": f"HTTP {exc.code}: {body_text}"}


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def _cli_post(payload: list, endpoint: str) -> int:
    """Execute the POST and return exit code (0 = success, 1 = failure)."""
    if len(payload) == 0:
        print("written=0 (empty payload)")
        return 0

    body = _json_dumps(payload).encode("utf-8")
    req = _url_request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with _url_request.urlopen(req, timeout=10) as resp:
            result = _json_loads(resp.read().decode("utf-8"))
        print(f"written={result.get('written', 0)}")
        return 0
    except _url_error.HTTPError as exc:
        body_text = ""
        try:
            body_text = exc.read().decode("utf-8")
        except Exception:
            pass
        print(f"error: HTTP {exc.code} from daemon: {body_text}", file=_stderr)
        return 1
    except _url_error.URLError as exc:
        # Daemon down — write queue fallback
        queue_dir = _get_queue_dir()
        try:
            fallback_path = _write_queue_fallback(payload, queue_dir)
            print(
                f"Daemon unreachable — payload written to {fallback_path}",
                file=_stderr,
            )
        except Exception as fallback_exc:
            print(
                f"error: daemon unreachable and fallback failed: {fallback_exc}",
                file=_stderr,
            )
        print(f"error: connection error: {exc}", file=_stderr)
        return 1


def main() -> int:
    """Parse args, POST to daemon, return exit code."""
    parser = ArgumentParser(
        description="Post event payload to Bastion daemon"
    )
    parser.add_argument(
        "--payload",
        required=True,
        help="JSON array of event objects",
    )
    parser.add_argument(
        "--endpoint",
        default=_DEFAULT_ENDPOINT,
        help=f"Full URL of the findings endpoint (default: {_DEFAULT_ENDPOINT})",
    )
    args = parser.parse_args()

    # Parse JSON locally
    try:
        payload = _json_loads(args.payload)
    except JSONDecodeError as exc:
        print(f"error: invalid JSON payload: {exc}", file=_stderr)
        return 1

    if not isinstance(payload, list):
        print("error: payload must be a JSON array", file=_stderr)
        return 1

    return _cli_post(payload, args.endpoint)


if __name__ == "__main__":
    _sys_exit(main())

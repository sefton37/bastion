"""
test_writer.py — Writer tests for Bastion v0 (Spec #222).

DoD coverage:
  test_write_finding_function_exists              -> DOD-17
  test_writer_is_stdlib_only                      -> DOD-18
  test_queue_fallback_creates_file_when_daemon_down -> DOD-19
  test_queue_fallback_file_is_valid_json          -> DOD-19 (content check)
  test_write_finding_returns_dict_on_success      -> DOD-17 (behavioral)
  test_write_finding_cli_daemon_down_exits_nonzero -> DOD-19 (CLI form)

All tests MUST FAIL before writer.py exists (ModuleNotFoundError for most,
FileNotFoundError for DOD-18 AST check).

Key invariant (DOD-19): when the daemon at /findings is unreachable,
write_finding() MUST write the payload to ~/.bastion-queue/<timestamp>.json
and NOT silently drop it. The queue is the safety net.
"""

import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent
WRITER_PY = BASTION_REPO / "writer.py"

# Stdlib module names (Python 3.12) — used in DOD-18 check
import sys as _sys
_STDLIB_NAMES = getattr(_sys, "stdlib_module_names", frozenset())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_writer():
    """Import writer module from bastion repo. Raises ModuleNotFoundError if absent."""
    if "writer" in sys.modules:
        del sys.modules["writer"]
    sys.path.insert(0, str(BASTION_REPO))
    import writer
    return writer


# ---------------------------------------------------------------------------
# DOD-17 — write_finding function exists
# ---------------------------------------------------------------------------

def test_write_finding_function_exists():
    """writer.py exports write_finding callable.

    DoD trace: DOD-17
    Fails pre-implementation: ModuleNotFoundError.
    """
    writer = _import_writer()

    assert hasattr(writer, "write_finding"), (
        "writer module has no 'write_finding' attribute. "
        "Define def write_finding(payload, endpoint) -> dict in writer.py."
    )
    assert callable(writer.write_finding), (
        "write_finding exists but is not callable."
    )


# ---------------------------------------------------------------------------
# DOD-18 — writer.py is stdlib-only (no third-party imports)
# ---------------------------------------------------------------------------

def test_writer_is_stdlib_only():
    """writer.py uses only stdlib imports — no third-party packages.

    DoD trace: DOD-18
    Command from DoD: python3 -c "import ast,sys; src=open('writer.py').read();
    tree=ast.parse(src); imports=[...]; third=[x for x in names if x and
    x.split('.')[0] not in sys.stdlib_module_names]; print(third)" -> []

    Fails pre-implementation: writer.py absent (FileNotFoundError).
    """
    assert WRITER_PY.exists(), (
        f"writer.py not found at {WRITER_PY}. "
        "This file must exist before the stdlib-only check can run."
    )

    src = WRITER_PY.read_text(encoding="utf-8")
    tree = ast.parse(src)

    imports = [
        n for n in ast.walk(tree)
        if isinstance(n, (ast.Import, ast.ImportFrom))
    ]
    names = [
        getattr(n, "module", None) or (
            getattr(n, "names", [{}])[0].get("name", "") if isinstance(n, ast.Import)
            else ""
        )
        for n in imports
    ]
    third_party = [
        x for x in names
        if x and x.split(".")[0] not in _STDLIB_NAMES
    ]

    assert third_party == [], (
        f"writer.py has third-party imports: {third_party}. "
        "writer.py must use stdlib only (DOD-18). "
        "Allowed: json, os, sys, urllib, pathlib, datetime, argparse, sqlite3."
    )


# ---------------------------------------------------------------------------
# DOD-19 — queue fallback when daemon is down
# ---------------------------------------------------------------------------

def test_queue_fallback_creates_file_when_daemon_down(tmp_path):
    """write_finding() writes to queue dir when daemon endpoint is unreachable.

    DoD trace: DOD-19
    Fails pre-implementation: ModuleNotFoundError.

    The endpoint http://127.0.0.1:19999 is chosen because no service
    listens there — guaranteed connection refused. write_finding() must
    catch the URLError and write a fallback .json file.
    """
    writer = _import_writer()

    queue_dir = tmp_path / "bastion-queue"
    payload = [{"event_type": "test", "source": "dod-19", "description": "queue test"}]
    dead_endpoint = "http://127.0.0.1:19999/findings"

    env_patch = {"BASTION_QUEUE_DIR": str(queue_dir)}

    # write_finding raises (URLError) or returns error dict — either is acceptable
    # as long as it writes to the queue
    original_env = os.environ.copy()
    os.environ["BASTION_QUEUE_DIR"] = str(queue_dir)
    try:
        try:
            writer.write_finding(payload, dead_endpoint)
        except Exception:
            pass  # URLError or similar is expected — we only care about the file
    finally:
        os.environ.clear()
        os.environ.update(original_env)

    assert queue_dir.exists(), (
        f"Queue directory {queue_dir} was not created. "
        "write_finding() must create BASTION_QUEUE_DIR on fallback (DOD-19)."
    )

    queue_files = list(queue_dir.glob("*.json"))
    assert len(queue_files) >= 1, (
        f"No .json files found in queue dir {queue_dir}. "
        "write_finding() must write the payload to a .json file on daemon-down."
    )


def test_queue_fallback_file_is_valid_json(tmp_path):
    """The fallback .json file written by write_finding() contains valid JSON.

    DoD trace: DOD-19 (content check)
    Fails pre-implementation: ModuleNotFoundError.
    """
    writer = _import_writer()

    queue_dir = tmp_path / "bastion-queue"
    payload = [{"event_type": "test", "source": "dod-19", "description": "json check"}]
    dead_endpoint = "http://127.0.0.1:19999/findings"

    os.environ["BASTION_QUEUE_DIR"] = str(queue_dir)
    original_env = os.environ.copy()
    os.environ["BASTION_QUEUE_DIR"] = str(queue_dir)
    try:
        try:
            writer.write_finding(payload, dead_endpoint)
        except Exception:
            pass
    finally:
        os.environ.clear()
        os.environ.update(original_env)

    queue_files = list(queue_dir.glob("*.json")) if queue_dir.exists() else []
    if not queue_files:
        pytest.fail(
            f"No queue files found in {queue_dir} — "
            "write_finding() must write a fallback file."
        )

    for f in queue_files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            pytest.fail(
                f"Queue fallback file {f} is not valid JSON: {exc}. "
                "Fallback files must contain the serialized payload."
            )
        assert isinstance(data, list), (
            f"Queue fallback file {f} contains {type(data)}, expected list. "
            "The payload written to queue must be a JSON array."
        )


def test_queue_fallback_cli_daemon_down(tmp_path):
    """writer.py CLI: daemon down writes queue file and exits nonzero.

    DoD trace: DOD-19 (CLI form — matches the DoD command exactly)
    Fails pre-implementation: writer.py absent (FileNotFoundError in subprocess).

    This test mirrors the DoD-19 command:
      python3 writer.py --payload '[...]' --endpoint http://127.0.0.1:5002/findings
      ls ~/.bastion-queue/*.json | wc -l -> >=1

    We use a tmp BASTION_QUEUE_DIR to isolate from the real queue.
    """
    if not WRITER_PY.exists():
        pytest.fail(
            f"writer.py not found at {WRITER_PY}. "
            "Create writer.py before running this test."
        )

    queue_dir = tmp_path / "bastion-queue"
    payload = json.dumps([
        {"event_type": "test", "source": "dod-19", "description": "queue test"}
    ])

    env = os.environ.copy()
    env["BASTION_QUEUE_DIR"] = str(queue_dir)

    result = subprocess.run(
        [
            sys.executable, str(WRITER_PY),
            "--payload", payload,
            "--endpoint", "http://127.0.0.1:19999/findings",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )

    # Exit nonzero (daemon is down — URLError must not exit 0)
    assert result.returncode != 0, (
        f"writer.py with daemon down exited 0, expected non-zero. "
        f"stdout: {result.stdout!r}\nstderr: {result.stderr!r}"
    )

    # Queue file must exist
    if not queue_dir.exists():
        pytest.fail(
            f"BASTION_QUEUE_DIR {queue_dir} was not created. "
            f"stdout: {result.stdout!r}\nstderr: {result.stderr!r}"
        )
    queue_files = list(queue_dir.glob("*.json"))
    assert len(queue_files) >= 1, (
        f"Expected >=1 .json files in {queue_dir}, found {len(queue_files)}. "
        f"writer.py must write fallback on connection failure."
    )


# ---------------------------------------------------------------------------
# DOD-17 behavioral — write_finding returns dict on success
# ---------------------------------------------------------------------------

def test_write_finding_returns_dict_on_success(tmp_path):
    """write_finding() returns a dict on successful HTTP 200.

    DoD trace: DOD-17 (behavioral — function returns result)
    Fails pre-implementation: ModuleNotFoundError.

    Uses unittest.mock to simulate a successful daemon response,
    so no live daemon is needed.
    """
    from unittest.mock import patch, MagicMock

    writer = _import_writer()

    # Mock urllib.request.urlopen to return a 200 with {"written": 1}
    import json as _json
    response_body = _json.dumps({"written": 1}).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = response_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    payload = [{"event_type": "test", "source": "unit-test", "description": "mock success"}]

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = writer.write_finding(payload, "http://127.0.0.1:5002/findings")

    assert isinstance(result, dict), (
        f"write_finding() returned {type(result)}, expected dict. "
        "On success, write_finding must return the parsed JSON response."
    )
    assert "written" in result, (
        f"write_finding() result missing 'written' key: {result}."
    )

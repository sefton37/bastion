"""
test_analyzer_gpu_fallback.py — CPU-fallback / GPU-coexistence tests (Spec #286, part 1a).

Issue #404. Bastion's analyzer was CUDA-OOM-wedged because decoherence-imagegen's
SDXL server pinned ~13.3GB VRAM idle >90% of the time. Part 1a of the fix: thread a
BASTION_OLLAMA_NUM_GPU env knob (default 0 = CPU) into the Ollama /api/chat request
body as options.num_gpu, so the analyzer never contends for VRAM by default.

DoD coverage:
  test_num_gpu_defaults_to_cpu         -> DOD-1-03a (default CPU, options.num_gpu == 0)
  test_num_gpu_env_override_respected  -> DOD-1-03b (env override, options.num_gpu == 1)

Both tests mock urllib.request.urlopen (per the existing pattern in
tests/test_analyzer.py) and inspect the ACTUAL request body handed to urlopen --
this closes the adversarial gap where DOD-1-03 alone (whole-file pytest pass)
could be satisfied by a trivial test that never exercises the override path.

analyzer.py currently (pre-implementation) never adds an "options" key to the
request body at all (analyzer.py:646-655) -- both tests are expected to FAIL
pre-implementation with an assertion on a missing/None 'options' key, not an
import error.
"""

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent


def _import_analyzer_fresh():
    """Force a fresh import of analyzer.py.

    Mirrors the _import_analyzer() helper in tests/test_analyzer.py. A fresh
    import (rather than reusing a cached sys.modules entry) is required here
    so that a module-level cached env read (the existing _OLLAMA_URL pattern
    in analyzer.py) picks up whatever BASTION_OLLAMA_NUM_GPU value the test
    just set via monkeypatch, regardless of whether the implementer reads the
    knob at import time or at call time inside analyze_events.
    """
    if "analyzer" in sys.modules:
        del sys.modules["analyzer"]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


def _make_mock_llm_response(fields: dict) -> MagicMock:
    """Minimal mocked Ollama /api/chat response (structured JSON content path)."""
    content_text = json.dumps(fields)
    response_body = json.dumps({"message": {"content": content_text}}).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = response_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


_SAMPLE_FIELDS = {
    "observation": "tcp/9999 listening on 0.0.0.0",
    "evidence": "tcp/9999 0.0.0.0 LISTEN",
    "basis": "OBSERVED",
    "confidence": 0.5,
    "severity": "medium",
    "matches_baseline": "no",
    "recommendation": "Investigate the open port.",
}

_TEST_EVENTS = [
    {
        "source": "port_map_collector",
        "diff": [{"status": "unexpected", "proto": "tcp", "port": 9999, "ip": "0.0.0.0"}],
    }
]


def test_num_gpu_defaults_to_cpu(tmp_archive_db, monkeypatch):
    """When BASTION_OLLAMA_NUM_GPU is unset, the request body carries options.num_gpu == 0.

    DoD trace: DOD-1-03a (Spec #286, part 1a -- CPU-fallback default).

    Fails pre-implementation: analyzer.py's request_body (lines 646-655) has no
    'options' key at all, so options.get('num_gpu') is None, not 0.
    """
    monkeypatch.delenv("BASTION_OLLAMA_NUM_GPU", raising=False)
    analyzer = _import_analyzer_fresh()

    captured = {}

    def _capturing_urlopen(req, timeout=None):
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _make_mock_llm_response(_SAMPLE_FIELDS)

    with patch("urllib.request.urlopen", side_effect=_capturing_urlopen):
        analyzer.analyze_events(_TEST_EVENTS, archive_db=tmp_archive_db)

    assert "body" in captured, (
        "urlopen was never called -- analyze_events did not send an Ollama request."
    )
    options = captured["body"].get("options")
    assert options is not None, (
        f"Request body has no 'options' key. Full body: {captured['body']}. "
        "analyze_events must thread BASTION_OLLAMA_NUM_GPU into options.num_gpu "
        "in the Ollama /api/chat request body (DOD-1-01/DOD-1-02)."
    )
    assert options.get("num_gpu") == 0, (
        f"options.num_gpu = {options.get('num_gpu')!r}, expected 0 (CPU default) "
        "when BASTION_OLLAMA_NUM_GPU is unset. The analyzer must default to CPU "
        "so it never contends with decoherence-imagegen's SDXL server for VRAM."
    )


def test_num_gpu_env_override_respected(tmp_archive_db, monkeypatch):
    """BASTION_OLLAMA_NUM_GPU=1 overrides the request body's options.num_gpu to 1.

    DoD trace: DOD-1-03b (Spec #286, part 1a -- env override path).

    Fails pre-implementation: same missing 'options' key as above -- there is
    no env-to-request-body wiring at all yet.
    """
    monkeypatch.setenv("BASTION_OLLAMA_NUM_GPU", "1")
    analyzer = _import_analyzer_fresh()

    captured = {}

    def _capturing_urlopen(req, timeout=None):
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _make_mock_llm_response(_SAMPLE_FIELDS)

    with patch("urllib.request.urlopen", side_effect=_capturing_urlopen):
        analyzer.analyze_events(_TEST_EVENTS, archive_db=tmp_archive_db)

    assert "body" in captured, (
        "urlopen was never called -- analyze_events did not send an Ollama request."
    )
    options = captured["body"].get("options") or {}
    assert options.get("num_gpu") == 1, (
        f"options.num_gpu = {options.get('num_gpu')!r}, expected 1 when "
        "BASTION_OLLAMA_NUM_GPU=1 is set in the environment. The env override "
        "is not being respected/threaded into the request body."
    )

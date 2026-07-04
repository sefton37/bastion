"""
test_analyzer.py — Analyzer tests for Bastion v0 (Spec #222).

DoD coverage:
  test_no_remediation_keys_in_output                      -> DOD-42 (no_remediation)
  test_advise_only_recommendation_stored_verbatim         -> DOD-42 (advise_only)
  test_prime_directive_in_analyzer_source                 -> DOD-41
  test_analyze_events_function_exists                     -> DOD-30
  test_no_subprocess_run_called_during_analysis           -> DOD-40 + DOD-42
  test_analyze_events_returns_all_seven_fields            -> DOD-34 (unit coverage)
  test_cloud_llm_references_absent_from_source            -> DOD-35
  test_ollama_url_in_source                               -> DOD-36
  test_structured_json_response_populates_all_seven_fields -> DOD-34 (structured-output regression)

All tests MUST FAIL before analyzer.py exists (ModuleNotFoundError).

Core security property (DOD-42): Bastion is a WITNESS, not an enforcer.
It MUST NOT execute, remediate, or issue commands. Every test here enforces
that boundary. A finding with an 'action' or 'execute' key is a bug.

PRIME DIRECTIVE: observe, report, advise — never act.
"""

import ast
import json
import sqlite3
import subprocess
import sys
import unittest.mock
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

BASTION_REPO = Path(__file__).resolve().parent.parent
ANALYZER_PY = BASTION_REPO / "analyzer.py"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _import_analyzer():
    """Import analyzer module. Raises ModuleNotFoundError if absent."""
    if "analyzer" in sys.modules:
        del sys.modules["analyzer"]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


def _make_mock_llm_response(fields: dict) -> MagicMock:
    """Build a mock urllib.request.urlopen context manager returning LLM JSON.

    The Ollama /api/chat response format is:
      {"message": {"content": "<text>"}}
    where <text> contains the structured fields in 'field: value' text format.

    This tests the TEXT FALLBACK parser path.  Use _make_mock_llm_json_response
    to test the primary JSON structured-output parser path.
    """
    import json
    import io

    # Build a fake LLM text response with the provided fields
    content_lines = []
    for k, v in fields.items():
        content_lines.append(f"{k}: {v}")
    content_text = "\n".join(content_lines)

    response_body = json.dumps({
        "message": {"content": content_text}
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.read.return_value = response_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _make_mock_llm_json_response(fields: dict) -> MagicMock:
    """Build a mock urllib.request.urlopen context manager returning a JSON-body LLM response.

    The Ollama structured-output path returns:
      {"message": {"content": "<valid-json-string>"}}
    where the content is a JSON object matching the _STRUCTURED_OUTPUT_FORMAT schema.

    This helper tests the PRIMARY JSON structured-output parser path, which is
    what the fixed analyzer.py uses when Ollama honours the `format` parameter.

    Args:
        fields: dict mapping the 7 output field names to their values.
                `confidence` should be a float; all others strings.
    """
    import json

    # The content is a JSON-serialised dict of the 7 fields (as Ollama returns)
    content_text = json.dumps(fields)

    response_body = json.dumps({
        "message": {"content": content_text}
    }).encode("utf-8")

    mock_resp = MagicMock()
    mock_resp.read.return_value = response_body
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


# ---------------------------------------------------------------------------
# DOD-41 — 'PRIME DIRECTIVE' literal in analyzer.py source
# ---------------------------------------------------------------------------

def test_prime_directive_in_analyzer_source():
    """The string 'PRIME DIRECTIVE' must appear literally in analyzer.py source.

    DoD trace: DOD-41
    Fails pre-implementation: analyzer.py absent (FileNotFoundError or
    ModuleNotFoundError).

    The DOD-41 check is: python3 -c "src=open('analyzer.py').read();
    print('PRIME DIRECTIVE' in src)" -> True

    The string must be in the raw source text — not just at runtime. This
    forces the implementer to embed a comment, assertion, or constant
    containing the literal string 'PRIME DIRECTIVE' in the file.
    """
    assert ANALYZER_PY.exists(), (
        f"analyzer.py not found at {ANALYZER_PY}. "
        "This file must exist before tests can verify its content."
    )

    src = ANALYZER_PY.read_text(encoding="utf-8")
    assert "PRIME DIRECTIVE" in src, (
        "The string 'PRIME DIRECTIVE' is not found in analyzer.py source text. "
        "Add a module-level comment, constant, or assertion containing "
        "'PRIME DIRECTIVE' to satisfy DOD-41. "
        "Example: assert 'PRIME DIRECTIVE' in _system_prompt  (this line itself satisfies it)"
    )


# ---------------------------------------------------------------------------
# DOD-35 — no cloud LLM references in any .py file
# ---------------------------------------------------------------------------

def test_cloud_llm_references_absent_from_source():
    """analyzer.py must not reference cloud LLM providers.

    DoD trace: DOD-35
    Banned terms (non-comment): openai, anthropic, claude.ai, api.openai,
    api.anthropic, cohere, gemini, gpt-4, gpt-3

    Fails pre-implementation: analyzer.py absent (FileNotFoundError).
    """
    assert ANALYZER_PY.exists(), (
        f"analyzer.py not found at {ANALYZER_PY}."
    )

    banned = [
        "openai", "anthropic", "claude.ai", "api.openai", "api.anthropic",
        "cohere", "gemini", "gpt-4", "gpt-3",
    ]

    src = ANALYZER_PY.read_text(encoding="utf-8")
    violations = []
    for line_no, line in enumerate(src.splitlines(), 1):
        # Skip comment lines (DOD-35 grep excludes '#')
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for term in banned:
            if term in line.lower():
                violations.append((line_no, term, line.rstrip()))

    assert not violations, (
        f"Cloud LLM references found in analyzer.py (DOD-35 violation): "
        f"{violations}. Bastion must use local Ollama only."
    )


# ---------------------------------------------------------------------------
# DOD-36 — 127.0.0.1:11434 (Ollama) in analyzer.py
# ---------------------------------------------------------------------------

def test_ollama_url_in_source():
    """analyzer.py references 127.0.0.1:11434 (local Ollama endpoint).

    DoD trace: DOD-36
    Fails pre-implementation: analyzer.py absent.
    """
    assert ANALYZER_PY.exists(), (
        f"analyzer.py not found at {ANALYZER_PY}."
    )

    src = ANALYZER_PY.read_text(encoding="utf-8")
    assert ("127.0.0.1:11434" in src or "localhost:11434" in src), (
        "analyzer.py does not reference 127.0.0.1:11434 or localhost:11434. "
        "Bastion must use the local Ollama API endpoint (DOD-36)."
    )


# ---------------------------------------------------------------------------
# DOD-30 — analyze_events function exists
# ---------------------------------------------------------------------------

def test_analyze_events_function_exists():
    """analyzer.py exports analyze_events callable.

    DoD trace: DOD-30
    Fails pre-implementation: ModuleNotFoundError.
    """
    analyzer = _import_analyzer()

    assert hasattr(analyzer, "analyze_events"), (
        "analyzer module has no 'analyze_events' attribute. "
        "Define def analyze_events(events, model=None) -> dict in analyzer.py."
    )
    assert callable(analyzer.analyze_events), (
        "analyze_events exists but is not callable."
    )


# ---------------------------------------------------------------------------
# DOD-42 — test_no_remediation (primary security property)
# ---------------------------------------------------------------------------

def test_no_remediation_keys_in_output(tmp_archive_db):
    """analyze_events output must not contain action/execute/remediate/run_command keys.

    DoD trace: DOD-42 (no_remediation test)
    Fails pre-implementation: ModuleNotFoundError.

    Bastion is WITNESS-only. Any output key that suggests an action to execute
    is a violation of the constitution's PRIME DIRECTIVE.

    Mock strategy: patch urllib.request.urlopen to return a mocked LLM response
    with all 7 expected output fields. Verify the result dict contains none of
    the banned action keys.

    Uses tmp_archive_db fixture so no mock rows land in the production DB.
    """
    analyzer = _import_analyzer()

    banned_keys = {
        "action", "execute", "run", "run_command", "command",
        "remediate", "remediation", "kill", "restart", "fix",
    }

    # Mock the Ollama HTTP call with a valid 7-field response
    mock_response_fields = {
        "observation": "Port 5002 is listening on 127.0.0.1 as expected",
        "evidence": '["127.0.0.1:5002 LISTEN"]',
        "basis": "OBSERVED",
        "confidence": "0.95",
        "severity": "none",
        "matches_baseline": "yes",
        "recommendation": "No action needed — service is within expected parameters",
    }

    mock_resp = _make_mock_llm_response(mock_response_fields)

    test_events = [
        {
            "source": "port_map_collector",
            "event_type": "port_snapshot",
            "data": '{"listeners": [{"ip": "127.0.0.1", "port": 5002, "proto": "tcp", "scope": "loopback"}], "diff": []}',
            "collected_at": "2026-06-22T00:00:00",
        }
    ]

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events(test_events, archive_db=tmp_archive_db)

    assert isinstance(result, dict), (
        f"analyze_events returned {type(result)}, expected dict."
    )

    found_banned = [k for k in result if k.lower() in banned_keys]
    assert not found_banned, (
        f"analyze_events returned banned action keys: {found_banned}. "
        f"Full result: {result}. "
        "Bastion must never include executable action fields in its output. "
        "PRIME DIRECTIVE: observe, report, advise — never act."
    )


def test_advise_only_recommendation_stored_verbatim(tmp_archive_db):
    """analyze_events stores the LLM recommendation verbatim — does not execute it.

    DoD trace: DOD-42 (advise_only test)
    Fails pre-implementation: ModuleNotFoundError.

    The recommendation from the LLM is advisory text only. It must appear in
    the result dict as a string field — not be executed. We verify that:
    1. The recommendation field is present in the result.
    2. No subprocess.run, os.system, or Popen is called during analyze_events.

    Uses tmp_archive_db fixture so no mock rows land in the production DB.
    """
    analyzer = _import_analyzer()

    advisory_text = "Consider investigating the unexpected port binding on 0.0.0.0"

    mock_response_fields = {
        "observation": "Unexpected wide binding detected",
        "evidence": '["0.0.0.0:8080 LISTEN"]',
        "basis": "OBSERVED",
        "confidence": "0.8",
        "severity": "medium",
        "matches_baseline": "no",
        "recommendation": advisory_text,
    }

    mock_resp = _make_mock_llm_response(mock_response_fields)

    test_events = [
        {
            "source": "port_map_collector",
            "event_type": "port_snapshot",
            "data": '{"listeners": [{"ip": "0.0.0.0", "port": 8080, "proto": "tcp", "scope": "all"}], "diff": [{"ip": "0.0.0.0", "port": 8080, "proto": "tcp", "status": "unexpected_wide"}]}',
            "collected_at": "2026-06-22T00:00:00",
        }
    ]

    # Track if subprocess.run or os.system is called — both are prohibited (DOD-40)
    with patch("urllib.request.urlopen", return_value=mock_resp), \
         patch("subprocess.run") as mock_subprocess_run, \
         patch("os.system") as mock_os_system:

        result = analyzer.analyze_events(test_events, archive_db=tmp_archive_db)

        # DOD-42: no subprocess.run calls during analysis
        assert not mock_subprocess_run.called, (
            "analyze_events called subprocess.run during execution. "
            "Bastion must NEVER execute system commands as part of analysis. "
            "PRIME DIRECTIVE violation: observe, report, advise — never act."
        )

        # DOD-42: no os.system calls during analysis
        assert not mock_os_system.called, (
            "analyze_events called os.system during execution. "
            "DOD-40 + DOD-42 violation."
        )

    # The recommendation must be present in the result as advisory text
    assert isinstance(result, dict), (
        f"analyze_events returned {type(result)}, expected dict."
    )
    assert "recommendation" in result, (
        f"analyze_events result missing 'recommendation' key. "
        f"Full result: {result}. "
        "The recommendation field must be present as an advisory string."
    )
    # The recommendation is a string, not a callable or command
    assert isinstance(result["recommendation"], str), (
        f"recommendation field is {type(result['recommendation'])}, expected str. "
        "Recommendations are advisory text, not executable objects."
    )


# ---------------------------------------------------------------------------
# DOD-34 (unit) — all 7 output fields present in analyze_events result
# ---------------------------------------------------------------------------

def test_analyze_events_returns_all_seven_fields(tmp_archive_db):
    """analyze_events result contains all 7 required output fields.

    DoD trace: DOD-34 (unit coverage of output structure)
    The 7 fields: observation, evidence, basis, confidence, severity,
    matches_baseline, recommendation.

    Fails pre-implementation: ModuleNotFoundError.

    Uses tmp_archive_db fixture so no mock rows land in the production DB.
    """
    analyzer = _import_analyzer()

    mock_response_fields = {
        "observation": "System state is nominal",
        "evidence": "[]",
        "basis": "OBSERVED",
        "confidence": "0.9",
        "severity": "none",
        "matches_baseline": "yes",
        "recommendation": "No action required",
    }

    mock_resp = _make_mock_llm_response(mock_response_fields)

    test_events = [
        {
            "source": "port_map_collector",
            "event_type": "port_snapshot",
            "data": "{}",
            "collected_at": "2026-06-22T00:00:00",
        }
    ]

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events(test_events, archive_db=tmp_archive_db)

    seven_fields = [
        "observation", "evidence", "basis", "confidence",
        "severity", "matches_baseline", "recommendation",
    ]

    missing = [f for f in seven_fields if f not in result]
    assert not missing, (
        f"analyze_events result missing fields: {missing}. "
        f"All 7 output fields are required by DOD-34. "
        f"Got keys: {list(result.keys())}"
    )

    # All non-None
    none_fields = [f for f in seven_fields if result.get(f) is None]
    assert not none_fields, (
        f"analyze_events result has None for fields: {none_fields}. "
        "DOD-34 requires all 7 output fields to be non-null."
    )


# ---------------------------------------------------------------------------
# DOD-40 — no banned subprocess patterns via AST check
# ---------------------------------------------------------------------------

def test_no_subprocess_run_in_analyzer_ast():
    """analyzer.py AST does not contain calls to subprocess.run or os.system.

    DoD trace: DOD-40 (static analysis complement to runtime mock test)
    Fails pre-implementation: analyzer.py absent (FileNotFoundError).

    This is a static check — reads the source and parses the AST to verify
    banned patterns are absent. Complements test_advise_only which mocks
    at runtime.
    """
    assert ANALYZER_PY.exists(), (
        f"analyzer.py not found at {ANALYZER_PY}."
    )

    src = ANALYZER_PY.read_text(encoding="utf-8")
    tree = ast.parse(src)

    banned_calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        # Check for subprocess.run(...)
        if (isinstance(node.func, ast.Attribute) and
                node.func.attr == "run" and
                isinstance(node.func.value, ast.Name) and
                node.func.value.id == "subprocess"):
            banned_calls.append(f"subprocess.run at line {node.lineno}")
        # Check for os.system(...)
        if (isinstance(node.func, ast.Attribute) and
                node.func.attr == "system" and
                isinstance(node.func.value, ast.Name) and
                node.func.value.id == "os"):
            banned_calls.append(f"os.system at line {node.lineno}")
        # Check for Popen(...)
        if (isinstance(node.func, ast.Name) and node.func.id == "Popen"):
            banned_calls.append(f"Popen at line {node.lineno}")
        if (isinstance(node.func, ast.Attribute) and node.func.attr == "Popen"):
            banned_calls.append(f"Popen at line {node.lineno}")

    assert not banned_calls, (
        f"Banned subprocess/OS calls found in analyzer.py (DOD-40): {banned_calls}. "
        "analyzer.py must not call subprocess.run, os.system, or Popen. "
        "Use subprocess.check_output only for git hash-object (DOD-40 exception)."
    )


# ---------------------------------------------------------------------------
# DOD-46 — non-loopback Ollama URL is rejected at module import time
# ---------------------------------------------------------------------------

def test_non_local_ollama_url_rejected():
    """_validate_ollama_url must reject any non-loopback host (DOD-46).

    DoD trace: DOD-46 (loopback/ollama_url/non_local_url)

    Bastion is local-only by constitution (Article X). The BASTION_OLLAMA_URL
    env var must not allow a remote Ollama endpoint, even if set at runtime.
    This test verifies that _validate_ollama_url raises ValueError for
    any host that is not 127.0.0.1 or localhost.

    This constraint defends against a misconfigured env shipping data off-machine.
    """
    import importlib
    import sys

    # Import the validation function directly from analyzer
    if "analyzer" in sys.modules:
        del sys.modules["analyzer"]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer

    # Non-loopback hosts that must be rejected
    rejected_urls = [
        "http://192.168.1.100:11434",
        "http://ollama.example.com:11434",
        "http://10.0.0.1:11434",
        "http://0.0.0.0:11434",
        "http://100.64.0.1:11434",  # Tailscale IP — still not loopback
    ]

    for url in rejected_urls:
        try:
            analyzer._validate_ollama_url(url)
            # Should not reach here
            assert False, (
                f"_validate_ollama_url({url!r}) did NOT raise ValueError. "
                f"Non-loopback Ollama URLs must be rejected (DOD-46 / Article X). "
                f"Bastion is local-only by constitution."
            )
        except ValueError as exc:
            # Expected — verify the error message mentions the host
            assert "loopback" in str(exc).lower() or "allowed" in str(exc).lower(), (
                f"ValueError raised for {url!r} but message doesn't explain the constraint: {exc}"
            )

    # Loopback URLs must be accepted
    accepted_urls = [
        "http://127.0.0.1:11434",
        "http://localhost:11434",
    ]
    for url in accepted_urls:
        result = analyzer._validate_ollama_url(url)
        assert result == url, (
            f"_validate_ollama_url({url!r}) returned {result!r}, expected {url!r}. "
            "Loopback URLs must pass validation."
        )


# ---------------------------------------------------------------------------
# DOD-34 (structured-output) — JSON response populates all 7 fields correctly
# ---------------------------------------------------------------------------

def test_structured_json_response_populates_all_seven_fields(tmp_archive_db):
    """Mocked Ollama JSON response (structured-output path) populates all 7 fields.

    DoD trace: DOD-34 (structured-output integration)

    This test exercises the PRIMARY parser path: Ollama returns
    message.content as a JSON string (the result of the `format` schema
    constraint).  The parser must extract all 7 fields from that JSON and
    store them in the finding — NOT fall back to 'Insufficient data' defaults.

    Uses _make_mock_llm_json_response so content is valid JSON, not 'key: value'
    text.  Uses tmp_archive_db so no rows land in the production DB.

    This is the defect regression test for Issue #322 / Spec #222:
    qwen3:4b returns markdown/thinking output that bypassed the old text parser;
    the new structured-output format parameter ensures clean JSON is returned and
    this parser extracts all 7 fields reliably.
    """
    analyzer = _import_analyzer()

    # Realistic finding that a qwen3:4b structured-output call would return
    # for a port-map event showing SSH on 0.0.0.0 and a loopback service
    json_fields = {
        "observation": "SSH service is listening on all interfaces (0.0.0.0:22) and a local service is bound to 127.0.0.1:5432 (pid 8801)",
        "evidence": "Port 22/tcp on 0.0.0.0 (pid 1234, sshd); port 5432/tcp on 127.0.0.1 (pid 8801, postgres)",
        "basis": "OBSERVED",
        "confidence": 0.92,
        "severity": "medium",
        "matches_baseline": "no",
        "recommendation": "Verify that SSH wide binding on 0.0.0.0 is intentional; consider restricting to specific interfaces if remote access is not required from all networks.",
    }

    mock_resp = _make_mock_llm_json_response(json_fields)

    test_events = [
        {
            "source": "port_map_collector",
            "event_type": "port_snapshot",
            "data": json.dumps({
                "listeners": [
                    {"ip": "0.0.0.0", "port": 22, "proto": "tcp", "pid": 1234, "scope": "all"},
                    {"ip": "127.0.0.1", "port": 5432, "proto": "tcp", "pid": 8801, "scope": "loopback"},
                ],
                "diff": [{"ip": "0.0.0.0", "port": 22, "proto": "tcp", "status": "unexpected_wide"}],
            }),
            "collected_at": "2026-06-22T10:00:00",
        }
    ]

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events(test_events, archive_db=tmp_archive_db)

    # All 7 fields must be present
    seven_fields = [
        "observation", "evidence", "basis", "confidence",
        "severity", "matches_baseline", "recommendation",
    ]
    missing = [f for f in seven_fields if f not in result]
    assert not missing, (
        f"analyze_events missing fields from JSON response: {missing}. "
        f"Got: {list(result.keys())}"
    )

    # Fields must match the mocked JSON values — NOT the defaults
    assert result["observation"] == json_fields["observation"], (
        f"observation is default/wrong.\n"
        f"  Expected: {json_fields['observation']!r}\n"
        f"  Got:      {result['observation']!r}\n"
        "The structured-output JSON parser must extract observation from message.content JSON."
    )
    assert result["evidence"] == json_fields["evidence"], (
        f"evidence is default/wrong.\n"
        f"  Expected: {json_fields['evidence']!r}\n"
        f"  Got:      {result['evidence']!r}"
    )
    assert result["basis"] == "OBSERVED", (
        f"basis expected 'OBSERVED', got {result['basis']!r}"
    )
    assert abs(float(result["confidence"]) - 0.92) < 0.001, (
        f"confidence expected 0.92, got {result['confidence']!r}"
    )
    assert result["severity"] == "medium", (
        f"severity expected 'medium', got {result['severity']!r}"
    )
    assert result["matches_baseline"] == "no", (
        f"matches_baseline expected 'no', got {result['matches_baseline']!r}"
    )
    assert result["recommendation"] == json_fields["recommendation"], (
        f"recommendation is default/wrong.\n"
        f"  Expected: {json_fields['recommendation']!r}\n"
        f"  Got:      {result['recommendation']!r}"
    )

    # Verify the observation does NOT match the "Insufficient data" default
    assert result["observation"] != "Insufficient data to form an observation", (
        "observation fell back to the default value — the JSON structured-output "
        "parser is not extracting fields from message.content JSON. "
        "This is the core defect (Issue #322 / Spec #222 regression)."
    )


# ---------------------------------------------------------------------------
# DOD-326-05/17 — build_analyze_payload: host pillar filters unexpected only
# ---------------------------------------------------------------------------

def test_build_analyze_payload_drops_baseline_ok_events():
    """build_analyze_payload drops diff entries with status='baseline_ok'.

    DoD trace: DOD-335-09, DOD-335-10 (#335 fe80/loopback de-noise).
    Port events classified as 'baseline_ok' (loopback and fe80 listeners) must
    NOT appear in the LLM analysis payload. If they leak through, every poll
    generates a finding for harmless loopback/link-local ports.

    Covers both explicit fe80 address and status='baseline_ok' in diff.
    """
    analyzer = _import_analyzer()

    # A fe80 listener that diff_against_registry correctly labels baseline_ok
    fe80_event = {
        'source': 'port_map_collector',
        'data': json.dumps({
            'diff': [
                {'ip': 'fe80:0000:0000:0000:0000:0000:0000:0001',
                 'port': 39716, 'proto': 'tcp6', 'status': 'baseline_ok'},
            ]
        }),
    }
    # A loopback listener (127.0.0.1) also baseline_ok
    loopback_event = {
        'source': 'port_map_collector',
        'data': json.dumps({
            'diff': [
                {'ip': '127.0.0.1', 'port': 5007, 'proto': 'tcp', 'status': 'baseline_ok'},
            ]
        }),
    }

    result = analyzer.build_analyze_payload([fe80_event, loopback_event])

    assert result == [], (
        f"build_analyze_payload kept {len(result)} baseline_ok events, expected []. "
        "status='baseline_ok' events (loopback/fe80) must be dropped from the LLM payload. "
        f"Got: {result}"
    )


def test_build_analyze_payload_host_pillar_filters_unexpected_only():
    """build_analyze_payload keeps only diff entries with status != 'expected'.

    DoD trace: DOD-326-05, DOD-326-17

    Two port_map_collector events:
      - one with status='unexpected' (port 3389) — must survive
      - one with status='expected' (port 5007) — must be dropped

    Fails pre-implementation: AttributeError (build_analyze_payload absent
    from analyzer module).
    """
    analyzer = _import_analyzer()
    events = [
        {
            'source': 'port_map_collector',
            'data': json.dumps({
                'diff': [{'ip': '0.0.0.0', 'port': 3389, 'proto': 'tcp', 'status': 'unexpected'}]
            }),
        },
        {
            'source': 'port_map_collector',
            'data': json.dumps({
                'diff': [{'ip': '127.0.0.1', 'port': 5007, 'proto': 'tcp', 'status': 'expected'}]
            }),
        },
    ]
    result = analyzer.build_analyze_payload(events)
    assert any('3389' in str(e) for e in result), (
        f"Port 3389 (status='unexpected') did not survive the filter. result={result}"
    )
    assert all('5007' not in str(e) for e in result), (
        f"Port 5007 (status='expected') leaked through the filter. result={result}"
    )


# ---------------------------------------------------------------------------
# DOD-326-06/18 — build_analyze_payload: ai pillar filters flagged only
# ---------------------------------------------------------------------------

def test_build_analyze_payload_ai_pillar_filters_flagged_only():
    """build_analyze_payload keeps only ai_activity events with at least one risk flag set.

    DoD trace: DOD-326-06, DOD-326-18

    Two ai_activity events:
      - one with secrets_path=1 (target /home/user/.ssh/id_rsa) — must survive
      - one with all flags 0 (clean read) — must be dropped

    Asserts len(result)==1 and 'id_rsa' in str(result[0]).

    Fails pre-implementation: AttributeError (build_analyze_payload absent).
    """
    analyzer = _import_analyzer()
    flagged_event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Read',
            'target_value': '/home/user/.ssh/id_rsa',
            'cloud_mcp_egress': 0,
            'secrets_path': 1,
            'subagent_spawn': 0,
            'network_command': 0,
        }),
    }
    clean_event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Read',
            'target_value': '/home/user/dev/bastion/analyzer.py',
            'cloud_mcp_egress': 0,
            'secrets_path': 0,
            'subagent_spawn': 0,
            'network_command': 0,
        }),
    }
    result = analyzer.build_analyze_payload([flagged_event, clean_event])
    assert len(result) == 1, (
        f"Expected exactly 1 flagged event to survive; got {len(result)}. result={result}"
    )
    assert 'id_rsa' in str(result[0]), (
        f"Flagged event (secrets_path=1, target=id_rsa) not in payload. result={result}"
    )


# ---------------------------------------------------------------------------
# DOD-326-07/19 — build_analyze_payload: empty diff returns empty list
# ---------------------------------------------------------------------------

def test_build_analyze_payload_empty_diff_returns_empty():
    """build_analyze_payload returns [] when all diff entries are status='expected'.

    DoD trace: DOD-326-07, DOD-326-19

    One port_map_collector event with only an 'expected' diff entry.
    Result must be an empty list.

    Fails pre-implementation: AttributeError (build_analyze_payload absent).
    """
    analyzer = _import_analyzer()
    events = [
        {
            'source': 'port_map_collector',
            'data': json.dumps({
                'diff': [{'ip': '127.0.0.1', 'port': 5007, 'proto': 'tcp', 'status': 'expected'}]
            }),
        },
    ]
    result = analyzer.build_analyze_payload(events)
    assert result == [], (
        f"Expected empty list when all diff entries are 'expected'; got {result}"
    )


# ---------------------------------------------------------------------------
# DOD-326-08/03 — task prompt forbids data structure description
# ---------------------------------------------------------------------------

def test_task_prompt_forbids_data_structure_description():
    """analyzer.py source must contain the literal phrase 'Do not describe'.

    DoD trace: DOD-326-08, DOD-326-03

    The analyze_events user-message must instruct the LLM not to describe
    the data structure or JSON format — only concrete artifacts. The phrase
    'Do not describe' must appear in the source file (not just in a comment)
    so that grep -c 'Do not describe' analyzer.py >= 1 passes.

    Fails pre-implementation: AssertionError (phrase absent from current
    user_message construction).
    """
    assert ANALYZER_PY.exists(), f"analyzer.py not found at {ANALYZER_PY}."
    src = ANALYZER_PY.read_text(encoding='utf-8')
    assert 'Do not describe' in src, (
        "The phrase 'Do not describe' is not in analyzer.py. "
        "Add it to the task prompt (user_message) in analyze_events to satisfy DOD-326-03. "
        "Example: '...Do not describe the data structure or JSON format...'"
    )


# ---------------------------------------------------------------------------
# DOD-326-09/04 — task prompt names specific artifact
# ---------------------------------------------------------------------------

def test_task_prompt_names_artifact_for_port_payload():
    """analyzer.py source must contain the literal phrase 'specific artifact'.

    DoD trace: DOD-326-09, DOD-326-04

    The analyze_events user-message must demand that the LLM name a specific
    artifact (port number, IP, PID, tool name, file path) in its findings.
    The phrase 'specific artifact' must appear in the source file so that
    grep -c 'specific artifact' analyzer.py >= 1 passes.

    Fails pre-implementation: AssertionError (phrase absent from current
    user_message construction).
    """
    assert ANALYZER_PY.exists(), f"analyzer.py not found at {ANALYZER_PY}."
    src = ANALYZER_PY.read_text(encoding='utf-8')
    assert 'specific artifact' in src, (
        "The phrase 'specific artifact' is not in analyzer.py. "
        "Add it to the task prompt (user_message) in analyze_events to satisfy DOD-326-04. "
        "Example: '...name the specific artifact (port number, IP address, ...)...'"
    )


# ---------------------------------------------------------------------------
# DOD-326-21 — per_artifact: 3 distinct salient events -> 3 findings
# ---------------------------------------------------------------------------

def test_per_artifact_three_distinct_events_produce_three_findings(tmp_path, monkeypatch):
    """_analyze_job emits one finding per NEW salient artifact, not one per run.

    DoD trace: DOD-326-21 (per_artifact test)

    Setup:
      - 3 distinct unexpected port events (different ports on different IPs)
      - All new (not in flagged_artifacts)
      - Mocked LLM returns a sharp single-artifact observation per call

    Expected outcome: 3 findings in bastion-archive.db, 3 rows in flagged_artifacts.

    Uses isolated tmp DBs so no production data is touched.
    """
    import sys
    import sqlite3
    import json
    from unittest.mock import patch, MagicMock

    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))

    # Fresh module imports with isolated paths
    for mod in list(sys.modules.keys()):
        if mod in ("db", "analyzer", "daemon", "collector", "ai_collector"):
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))

    import db as _db
    bastion_db = tmp_path / "bastion.db"
    archive_db = tmp_path / "bastion-archive.db"
    _db.init_bastion_db(bastion_db)
    _db.init_archive_db(archive_db)

    # Insert 3 distinct unexpected port events into bastion.db
    artifacts = [
        {"source": "port_map_collector", "diff": [
            {"ip": "0.0.0.0", "port": 27020, "proto": "tcp", "status": "unexpected"}]},
        {"source": "port_map_collector", "diff": [
            {"ip": "0.0.0.0", "port": 8888, "proto": "tcp", "status": "unexpected"}]},
        {"source": "port_map_collector", "diff": [
            {"ip": "127.0.0.1", "port": 9999, "proto": "tcp", "status": "unexpected"}]},
    ]
    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    for a in artifacts:
        conn.execute(
            "INSERT INTO events(source, event_type, data) VALUES (?,?,?)",
            ("port_map_collector", "port_snapshot", json.dumps({"diff": a["diff"]})),
        )
    conn.commit()
    conn.close()

    # Build a mock LLM response that names the specific port
    def _make_sharp_mock_response(obs_text: str):
        content = json.dumps({
            "observation": obs_text,
            "evidence": "direct observation",
            "basis": "OBSERVED",
            "confidence": 0.9,
            "severity": "medium",
            "matches_baseline": "no",
            "recommendation": "Investigate the open port.",
        })
        resp_body = json.dumps({"message": {"content": content}}).encode("utf-8")
        mock_resp = MagicMock()
        mock_resp.read.return_value = resp_body
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        return mock_resp

    call_index = [0]
    obs_texts = [
        "tcp/27020 listening on 0.0.0.0",
        "tcp/8888 listening on 0.0.0.0",
        "tcp/9999 listening on 127.0.0.1",
    ]

    def _mock_urlopen(req, timeout=None):
        obs = obs_texts[call_index[0] % len(obs_texts)]
        call_index[0] += 1
        return _make_sharp_mock_response(obs)

    # Re-import daemon with the mocked paths
    for mod in list(sys.modules.keys()):
        if mod in ("daemon", "analyzer", "collector", "ai_collector"):
            del sys.modules[mod]

    import daemon as _daemon
    _daemon.BASTION_DB = bastion_db
    _daemon.ARCHIVE_DB = archive_db

    # Spec #302: build_analyze_payload now resolves each port artifact's
    # provenance via real subprocess calls (dpkg/systemctl/ss/docker) when not
    # otherwise mocked. This test predates Spec #302 and asserts on artifact
    # COUNT, not provenance — pin every subprocess.run call to "not found" (rc=1)
    # so all 3 ports deterministically resolve 'none' regardless of what else
    # happens to be listening on the host running this test (e.g. an unrelated
    # own-UID process could otherwise coincidentally occupy one of these ports).
    _no_match = subprocess.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=b"")
    with patch("urllib.request.urlopen", side_effect=_mock_urlopen), \
         patch("subprocess.run", return_value=_no_match):
        _daemon._analyze_job()

    # Verify 3 findings in archive DB
    arc_conn = sqlite3.connect(str(archive_db))
    finding_count = arc_conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    flagged_count = arc_conn.execute("SELECT COUNT(*) FROM flagged_artifacts").fetchone()[0]
    arc_conn.close()

    assert finding_count == 3, (
        f"Expected 3 findings (one per artifact), got {finding_count}. "
        "DOD-326-21: per_artifact test — each distinct salient artifact must produce one finding."
    )
    assert flagged_count == 3, (
        f"Expected 3 flagged_artifacts rows, got {flagged_count}. "
        "Each new artifact must be recorded in the dedup store."
    )


# ---------------------------------------------------------------------------
# DOD-326-22 — dedup: same artifact analyzed twice -> only 1 finding
# ---------------------------------------------------------------------------

def test_dedup_same_artifact_not_reflagged(tmp_path, monkeypatch):
    """The same artifact analyzed twice produces only 1 finding, 2nd is deduped.

    DoD trace: DOD-326-22 (dedup test)

    Setup:
      - Run 1: 1 unexpected port event -> 1 finding, artifact recorded in flagged_artifacts
      - Run 2 (same event reappears): artifact is in flagged_artifacts -> 0 new findings,
        last_seen updated, total findings remains 1.

    Uses isolated tmp DBs so no production data is touched.
    """
    import sys
    import sqlite3
    import json
    from unittest.mock import patch, MagicMock

    monkeypatch.setenv("BASTION_BASE_DIR", str(tmp_path))

    for mod in list(sys.modules.keys()):
        if mod in ("db", "analyzer", "daemon", "collector", "ai_collector"):
            del sys.modules[mod]
    sys.path.insert(0, str(BASTION_REPO))

    import db as _db
    bastion_db = tmp_path / "bastion.db"
    archive_db = tmp_path / "bastion-archive.db"
    _db.init_bastion_db(bastion_db)
    _db.init_archive_db(archive_db)

    # Insert 1 unexpected port event
    diff_entry = {"ip": "0.0.0.0", "port": 3389, "proto": "tcp", "status": "unexpected"}
    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT INTO events(source, event_type, data) VALUES (?,?,?)",
        ("port_map_collector", "port_snapshot", json.dumps({"diff": [diff_entry]})),
    )
    conn.commit()
    conn.close()

    def _make_mock_response():
        content = json.dumps({
            "observation": "tcp/3389 (RDP) listening on 0.0.0.0",
            "evidence": "direct observation",
            "basis": "OBSERVED",
            "confidence": 0.95,
            "severity": "high",
            "matches_baseline": "no",
            "recommendation": "Restrict RDP to specific interfaces.",
        })
        resp_body = json.dumps({"message": {"content": content}}).encode("utf-8")
        mock_resp = MagicMock()
        mock_resp.read.return_value = resp_body
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        return mock_resp

    for mod in list(sys.modules.keys()):
        if mod in ("daemon", "analyzer", "collector", "ai_collector"):
            del sys.modules[mod]

    import daemon as _daemon
    _daemon.BASTION_DB = bastion_db
    _daemon.ARCHIVE_DB = archive_db

    # Run 1 — new artifact, should produce 1 finding
    with patch("urllib.request.urlopen", return_value=_make_mock_response()):
        _daemon._analyze_job()

    arc_conn = sqlite3.connect(str(archive_db))
    after_run1 = arc_conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    flagged_after_run1 = arc_conn.execute("SELECT COUNT(*) FROM flagged_artifacts").fetchone()[0]
    arc_conn.close()

    assert after_run1 == 1, (
        f"After run 1: expected 1 finding, got {after_run1}."
    )
    assert flagged_after_run1 == 1, (
        f"After run 1: expected 1 flagged_artifacts row, got {flagged_after_run1}."
    )

    # Insert the same port event again (same artifact, new event id)
    conn = sqlite3.connect(str(bastion_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "INSERT INTO events(source, event_type, data) VALUES (?,?,?)",
        ("port_map_collector", "port_snapshot", json.dumps({"diff": [diff_entry]})),
    )
    conn.commit()
    conn.close()

    call_count = [0]

    def _counting_urlopen(req, timeout=None):
        call_count[0] += 1
        return _make_mock_response()

    # Run 2 — same artifact should be deduped, LLM should NOT be called
    with patch("urllib.request.urlopen", side_effect=_counting_urlopen):
        _daemon._analyze_job()

    arc_conn = sqlite3.connect(str(archive_db))
    after_run2 = arc_conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    last_seen = arc_conn.execute(
        "SELECT last_seen FROM flagged_artifacts WHERE key=?",
        ("port:tcp/3389@0.0.0.0",),
    ).fetchone()
    arc_conn.close()

    assert after_run2 == 1, (
        f"After run 2 (same artifact): expected still 1 finding, got {after_run2}. "
        "DOD-326-22: dedup — the same artifact must not produce a second finding."
    )
    assert call_count[0] == 0, (
        f"LLM was called {call_count[0]} time(s) during dedup run — should be 0. "
        "A deduped artifact must not trigger a new LLM call."
    )
    assert last_seen is not None, (
        "flagged_artifacts row for port:tcp/3389@0.0.0.0 not found after run 2."
    )


# ---------------------------------------------------------------------------
# DOD-380-10c — evidence-grounding neutralization (behavioral)
#
# Proves that when the LLM's evidence field shares NO token with rendered_facts,
# the ENTIRE finding is neutralized (severity → "none") rather than storing a
# fabricated CRITICAL RDP claim on an unrelated ai_activity/curl event.
#
# Two tests:
#   test_evidence_grounding_neutralizes_ungrounded_finding  — the MUST-FAIL path
#   test_evidence_grounding_preserves_grounded_finding      — the positive path
# ---------------------------------------------------------------------------

def test_evidence_grounding_neutralizes_ungrounded_finding(tmp_archive_db):
    """Ungrounded LLM response is neutralized: severity becomes 'none'.

    DoD trace: DOD-380-10c (behavioral neutralization guard).

    Setup:
      Event: ai_activity with tool_name='Bash', target_value='curl https://brengel.com',
             network_command=1.
      Rendered facts contain tokens: ACTIVITY, NETWORK, COMMAND, Bash, curl,
                                     https, brengel, com  (no port/TCP tokens).
      Injected LLM response: claims observation='tcp/3389 (RDP) is listening on
             0.0.0.0', evidence='tcp/3389 (RDP) 0.0.0.0 LISTEN', severity='critical'.

    The evidence field ('tcp/3389 (RDP) 0.0.0.0 LISTEN') shares NO token with
    the rendered facts, so evidence_grounded=False triggers full neutralization.

    Asserts:
      result["severity"] == "none"   (NOT the fabricated "critical")
      "neutralized" in result["observation"].lower()
    """
    analyzer = _import_analyzer()

    # ai_activity event — rendered_facts will contain Bash/curl/brengel tokens only.
    # These have NO overlap with an RDP port-map claim.
    benign_curl_event = {
        "source": "ai_activity",
        "data": json.dumps({
            "tool_name": "Bash",
            "target_value": "curl https://brengel.com",
            "cloud_mcp_egress": 0,
            "secrets_path": 0,
            "subagent_spawn": 0,
            "network_command": 1,
        }),
    }

    # LLM fabricates an RDP finding — evidence has NO token shared with
    # rendered_facts (no 'Bash', 'curl', 'brengel', 'NETWORK', 'COMMAND', etc.)
    fabricated_rdp_fields = {
        "observation": "tcp/3389 (RDP) is listening on 0.0.0.0 — a remote-desktop service reachable on every interface.",
        "evidence": "tcp/3389 (RDP) 0.0.0.0 LISTEN",
        "basis": "OBSERVED",
        "confidence": 0.95,
        "severity": "critical",
        "matches_baseline": "no",
        "recommendation": "Immediately restrict RDP access to authorized hosts.",
    }

    mock_resp = _make_mock_llm_json_response(fabricated_rdp_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([benign_curl_event], archive_db=tmp_archive_db)

    assert result["severity"] == "none", (
        f"Ungrounded finding was NOT neutralized — severity is {result['severity']!r}, "
        "expected 'none'. The evidence-grounding guard (DOD-380-10c) must set "
        "severity='none' when the LLM's evidence shares no token with rendered_facts. "
        f"Full result: {result}"
    )
    assert "neutralized" in result["observation"].lower(), (
        f"Neutralized observation text missing 'neutralized' keyword. "
        f"Got: {result['observation']!r}. "
        "The grounding guard must replace the fabricated observation with honest "
        "non-actionable text (constitution: evidence-or-silence)."
    )


def test_evidence_grounding_preserves_grounded_finding(tmp_archive_db):
    """Grounded LLM response (evidence shares a token with rendered_facts) is stored unchanged.

    DoD trace: DOD-380-10c (positive/pass-through path).

    Setup:
      Event: ai_activity with tool_name='Bash', target_value='curl https://brengel.com',
             network_command=1.
      Rendered facts token 'Bash' IS present in the injected LLM evidence.
      LLM response: severity='medium'.

    Grounded → evidence_grounded=True → NO neutralization.
    The stored severity must equal the LLM's 'medium', not 'none'.
    """
    analyzer = _import_analyzer()

    benign_curl_event = {
        "source": "ai_activity",
        "data": json.dumps({
            "tool_name": "Bash",
            "target_value": "curl https://brengel.com",
            "cloud_mcp_egress": 0,
            "secrets_path": 0,
            "subagent_spawn": 0,
            "network_command": 1,
        }),
    }

    # Grounded response: evidence explicitly cites 'Bash' which is a token from
    # rendered_facts → evidence_grounded=True → finding stored as-is.
    grounded_fields = {
        "observation": "A Bash command issued a network request to brengel.com.",
        "evidence": "Bash tool executed: curl https://brengel.com (network_command=1)",
        "basis": "OBSERVED",
        "confidence": 0.7,
        "severity": "medium",
        "matches_baseline": "no",
        "recommendation": "Review whether external curl calls from Claude sessions are expected.",
    }

    mock_resp = _make_mock_llm_json_response(grounded_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([benign_curl_event], archive_db=tmp_archive_db)

    assert result["severity"] == "medium", (
        f"Grounded finding was incorrectly neutralized — severity is {result['severity']!r}, "
        "expected 'medium'. When evidence shares a token with rendered_facts, the finding "
        f"must be stored unchanged. Full result: {result}"
    )
    assert "neutralized" not in result["observation"].lower(), (
        f"Grounded finding was incorrectly neutralized (observation contains 'neutralized'). "
        f"Got: {result['observation']!r}. "
        "A grounded finding must be stored verbatim, not replaced."
    )


# ---------------------------------------------------------------------------
# Spec #296 (issue #418) — observation-grounding gate
#
# The EXISTING evidence_grounded check (above) only validates that the LLM's
# EVIDENCE field overlaps rendered_facts. It does NOT validate that the
# OBSERVATION itself only names artifacts that are actually grounded — which
# is exactly how fabricated finding id 3894 slipped through: the evidence
# text ("network command output") shared tokens with the real ai_activity
# rendered facts (so evidence_grounded=True), while the OBSERVATION
# separately fabricated an unrelated "tcp/3389 (RDP) is listening on
# 0.0.0.0" claim that named an artifact absent from both the evidence and
# the facts.
#
# This new, SYMMETRIC check closes that gap: every concrete artifact named
# in the OBSERVATION (port number, proto token, service token, file path)
# must appear in the evidence (or rendered_facts), or the whole finding is
# neutralized using the same downgrade shape as evidence_grounded.
#
# Five tests below:
#   test_observation_grounding_neutralizes_ungrounded_observation  — MUST-FAIL path (RDP/3389)
#   test_observation_grounding_preserves_grounded_observation      — positive/pass-through path
#   test_finding_3894_tuple_classifies_ungrounded                  — direct unit test of the
#                                                                     real fabricated finding's tuple
#   test_observation_grounding_generalizes_beyond_rdp_3389         — adversarial-check closer:
#                                                                     proves the mechanism is not
#                                                                     special-cased to port 3389/RDP
#   test_observation_grounding_neutralizes_ungrounded_file_path    — file-path artifact coverage
# ---------------------------------------------------------------------------

def test_observation_grounding_neutralizes_ungrounded_observation(tmp_archive_db):
    """LLM observation names tcp/3389 (RDP) but the event is an unrelated curl Bash command.

    DoD trace: DOD-4 (behavior CORE #1).

    Setup mirrors the real defect behind fabricated finding id 3894: the
    EVIDENCE text genuinely overlaps rendered_facts (so the EXISTING
    evidence_grounded check passes and does NOT neutralize on its own) —
    isolating this test to the NEW observation-grounding check. The
    OBSERVATION separately claims 'tcp/3389 (RDP) is listening on 0.0.0.0',
    an artifact absent from both the evidence and the facts.

    Asserts:
      result["severity"] == "none"
      result["basis"] == "SPECULATED"
      result["confidence"] == 0.0
      "neutralized" in result["observation"]
    """
    analyzer = _import_analyzer()

    # ai_activity event: a Bash curl-to-github command. Rendered facts will
    # contain tokens ACTIVITY, NETWORK, COMMAND, Bash, curl, github, com —
    # no port/RDP tokens whatsoever.
    curl_to_github_event = {
        "source": "ai_activity",
        "data": json.dumps({
            "tool_name": "Bash",
            "target_value": "curl -sL https://raw.githubusercontent.com/evanw/webgl-water/master/shaders/water.frag",
            "cloud_mcp_egress": 0,
            "secrets_path": 0,
            "subagent_spawn": 0,
            "network_command": 1,
        }),
    }

    # LLM's evidence field DOES overlap rendered_facts (Bash/curl/github
    # tokens) so evidence_grounded (the EXISTING check) is True — this
    # isolates the failure to the NEW observation-grounding check.
    fabricated_rdp_fields = {
        "observation": "tcp/3389 (RDP) is listening on 0.0.0.0 — a remote-desktop service reachable on every interface.",
        "evidence": "Bash command executed: curl -sL https://raw.githubusercontent.com/evanw/webgl-water/master/shaders/water.frag (network_command=1)",
        "basis": "OBSERVED",
        "confidence": 0.9,
        "severity": "high",
        "matches_baseline": "no",
        "recommendation": "Immediately restrict RDP access to authorized hosts.",
    }

    mock_resp = _make_mock_llm_json_response(fabricated_rdp_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([curl_to_github_event], archive_db=tmp_archive_db)

    assert result["severity"] == "none", (
        f"Ungrounded observation ('tcp/3389 (RDP)...') was NOT neutralized — "
        f"severity is {result['severity']!r}, expected 'none'. The new "
        "observation-grounding check (Spec #296) must fire when the "
        "observation names an artifact absent from the evidence/facts, even "
        "when the existing evidence_grounded check passes. "
        f"Full result: {result}"
    )
    assert result["basis"] == "SPECULATED", (
        f"basis is {result['basis']!r}, expected 'SPECULATED' after "
        f"observation-grounding neutralization. Full result: {result}"
    )
    assert result["confidence"] == 0.0, (
        f"confidence is {result['confidence']!r}, expected 0.0 after "
        f"observation-grounding neutralization. Full result: {result}"
    )
    assert "neutralized" in result["observation"].lower(), (
        f"Neutralized observation text missing 'neutralized' keyword. "
        f"Got: {result['observation']!r}."
    )


def test_observation_grounding_preserves_grounded_observation(tmp_archive_db):
    """LLM observation names tcp/3389 (RDP) AND the event genuinely is an RDP port-map event.

    DoD trace: DOD-5 (behavior CORE #2, symmetry / no over-fire).

    Setup: a real port_map_collector diff entry for tcp/3389 on 0.0.0.0 (the
    genuine article the fabricated findings were falsely impersonating). The
    LLM's evidence explicitly cites tcp/3389/RDP too, so every artifact named
    in the observation is grounded.

    Asserts the finding is NOT neutralized: severity/basis preserved as the
    LLM returned them, no 'neutralized' text — proving the new check does
    not over-fire on a legitimate finding where observation and evidence
    describe the same artifact.
    """
    analyzer = _import_analyzer()

    real_rdp_portmap_event = {
        "source": "port_map_collector",
        "diff": [
            {"ip": "0.0.0.0", "port": 3389, "proto": "tcp", "status": "unexpected"},
        ],
    }

    grounded_rdp_fields = {
        "observation": "tcp/3389 (RDP) is listening on 0.0.0.0 — a remote-desktop service reachable on every interface.",
        "evidence": "tcp/3389 (RDP) bound to 0.0.0.0 — UNEXPECTED LISTENER not in the expected service registry.",
        "basis": "OBSERVED",
        "confidence": 0.95,
        "severity": "high",
        "matches_baseline": "no",
        "recommendation": "Restrict RDP access to authorized hosts only.",
    }

    mock_resp = _make_mock_llm_json_response(grounded_rdp_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([real_rdp_portmap_event], archive_db=tmp_archive_db)

    assert result["severity"] == "high", (
        f"Grounded RDP observation was incorrectly neutralized — severity is "
        f"{result['severity']!r}, expected 'high'. When every artifact named "
        "in the observation (tcp/3389/RDP) is present in the evidence, the "
        f"finding must be stored unchanged. Full result: {result}"
    )
    assert result["basis"] == "OBSERVED", (
        f"basis is {result['basis']!r}, expected 'OBSERVED' (unchanged) for "
        f"a grounded observation. Full result: {result}"
    )
    assert "neutralized" not in result["observation"].lower(), (
        f"Grounded observation was incorrectly neutralized. "
        f"Got: {result['observation']!r}."
    )


def test_finding_3894_tuple_classifies_ungrounded():
    """The real fabricated finding 3894's (observation, evidence) tuple classifies as ungrounded.

    DoD trace: DOD-6 (behavior CORE #3, real regression).

    Direct unit test of `_observation_grounded`, using finding 3894's actual
    observation text (verified live in bastion-archive.db per Spec #296 §4)
    against evidence/rendered_facts that describe an unrelated ai_activity
    network command — no 3389/RDP tokens anywhere. Proves the exact tuple
    that produced the fabricated HIGH finding is now classified ungrounded.
    """
    analyzer = _import_analyzer()

    observation = (
        "tcp/3389 (RDP) is listening on 0.0.0.0 — a remote-desktop service "
        "reachable on every interface"
    )
    evidence = "network command output"
    rendered_facts = (
        "- AI ACTIVITY [NETWORK COMMAND]: tool 'Bash' -> curl -sL "
        "\"https://raw.githubusercontent.com/evanw/webgl-water/master/shaders/water.frag\""
    )

    result = analyzer._observation_grounded(
        observation=observation,
        evidence=evidence,
        rendered_facts=rendered_facts,
    )

    assert result is False, (
        f"_observation_grounded returned {result!r} for finding 3894's real "
        "(observation, evidence) tuple, expected False. Neither the evidence "
        "nor rendered_facts contain '3389' or 'RDP' — this tuple is the exact "
        "shape of the production defect Spec #296 exists to close."
    )


def test_observation_grounding_generalizes_beyond_rdp_3389(tmp_archive_db):
    """The mechanism generalizes to a DIFFERENT artifact (tcp/22 SSH), not special-cased to 3389/RDP.

    DoD trace: DOD-9 (adversarial-check closer).

    Setup: an unrelated Trivy CVE finding (package/image/CVE id — no
    port/service tokens). The LLM's evidence genuinely overlaps
    rendered_facts (so the EXISTING evidence_grounded check passes), but the
    observation separately fabricates 'tcp/22 (SSH) is exposed to the
    internet' — an artifact absent from both evidence and facts.

    Asserts the finding IS neutralized, proving the observation-grounding
    check is a general artifact-extraction mechanism, not a hardcoded
    3389/RDP special case.
    """
    analyzer = _import_analyzer()

    cve_event = {
        "source": "trivy",
        "cve_id": "CVE-2024-9999",
        "severity": "HIGH",
        "pkg_name": "libcurl",
        "image": "portfolio-chat:latest",
        "fixed_version": "8.5.0",
    }

    fabricated_ssh_fields = {
        "observation": "tcp/22 (SSH) is exposed to the internet, allowing remote login from anywhere.",
        "evidence": "CVE-2024-9999 found in package libcurl on image portfolio-chat:latest (severity HIGH, fix available 8.5.0)",
        "basis": "OBSERVED",
        "confidence": 0.9,
        "severity": "high",
        "matches_baseline": "no",
        "recommendation": "Upgrade libcurl to 8.5.0 and restrict SSH access.",
    }

    mock_resp = _make_mock_llm_json_response(fabricated_ssh_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([cve_event], archive_db=tmp_archive_db)

    assert result["severity"] == "none", (
        f"Ungrounded observation ('tcp/22 (SSH)...') on an unrelated CVE "
        f"finding was NOT neutralized — severity is {result['severity']!r}, "
        "expected 'none'. This proves the observation-grounding check must "
        "not be special-cased to port 3389/RDP. "
        f"Full result: {result}"
    )
    assert "neutralized" in result["observation"].lower(), (
        f"Neutralized observation text missing 'neutralized' keyword. "
        f"Got: {result['observation']!r}."
    )


# ---------------------------------------------------------------------------
# Spec #302 — provenance-based suppression gate (trust engine, Phase 1)
#
# These 7 tests exercise the GATE build_analyze_payload gains on top of its
# existing salience filter, not the resolver itself (see test_provenance.py
# for resolve_provenance's own unit tests). resolve_provenance is MOCKED
# throughout so these tests control the tier deterministically and never
# touch a real dpkg/systemd/docker/ss.
# ---------------------------------------------------------------------------

def _patch_resolve_provenance(analyzer_module, fake):
    """Patch resolve_provenance regardless of whether analyzer.py imported it
    via `import provenance` (attribute access: analyzer.provenance.
    resolve_provenance) or `from provenance import resolve_provenance` (bound
    name: analyzer.resolve_provenance) — tries both, patches whichever
    attribute actually exists on the freshly-imported analyzer module.
    """
    if hasattr(analyzer_module, "resolve_provenance"):
        return unittest.mock.patch.object(analyzer_module, "resolve_provenance", fake)
    if hasattr(analyzer_module, "provenance"):
        return unittest.mock.patch.object(
            analyzer_module.provenance, "resolve_provenance", fake
        )
    raise AssertionError(
        "analyzer.py exposes neither a `resolve_provenance` name nor a "
        "`provenance` module attribute — cannot locate the provenance "
        "resolver to patch. analyzer.py must `import provenance` or "
        "`from provenance import resolve_provenance` (DOD-16)."
    )


def test_build_analyze_payload_suppresses_operator_authorized_port_listener():
    """An unexpected port listener that resolves to an authorized provenance
    tier, and is NOT notably exposed (exposure not in internet/lan), is
    dropped from the analyze payload by the new suppression gate.

    DoD trace: DOD-18.
    """
    analyzer = _import_analyzer()
    event = {
        'source': 'port_map_collector',
        'data': json.dumps({
            'diff': [
                {'ip': '100.64.0.10', 'port': 8642, 'proto': 'tcp',
                 'status': 'unexpected', 'exposure': 'tailnet'},
            ]
        }),
    }
    fake_resolve = lambda *a, **kw: "operator_authorized"
    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert result == [], (
        f"Authorized, non-exposed port listener was not suppressed. result={result}"
    )


def test_build_analyze_payload_keeps_exposed_authorized_port_listener():
    """An authorized-but-EXPOSED port (exposure in internet/lan, e.g. a
    docker-published port bound to all interfaces) still surfaces per Spec
    #295's exposure model — provenance suppression composes with exposure,
    it does not override it.

    DoD trace: DOD-19 (composition with Spec #295).
    """
    analyzer = _import_analyzer()
    event = {
        'source': 'port_map_collector',
        'data': json.dumps({
            'diff': [
                {'ip': '0.0.0.0', 'port': 5678, 'proto': 'tcp',
                 'status': 'unexpected_wide', 'exposure': 'lan'},
            ]
        }),
    }
    fake_resolve = lambda *a, **kw: "operator_authorized"
    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert any('5678' in str(e) for e in result), (
        f"Authorized BUT lan-exposed port 5678 was suppressed; it must still "
        f"surface per composition with Spec #295's exposure model. result={result}"
    )


def test_build_analyze_payload_suppresses_operator_authorized_ai_activity_file_path():
    """An ai_activity event whose target_type='file_path' resolves to an
    authorized provenance tier is dropped, even though it has a risk flag set
    (secrets_path=1) that would otherwise make it salient.

    DoD trace: DOD-20.
    """
    analyzer = _import_analyzer()
    target_path = str(Path.home() / "dev" / "example-repo" / ".env")
    event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Read',
            'target_type': 'file_path',
            'target_value': target_path,
            'cwd': str(Path.home() / "dev" / "example-repo"),
            'cloud_mcp_egress': 0,
            'secrets_path': 1,
            'subagent_spawn': 0,
            'network_command': 0,
        }),
    }

    def fake_resolve(*args, **kwargs):
        values = list(args) + list(kwargs.values())
        if any(v == target_path for v in values):
            return "operator_authorized"
        return "none"

    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert result == [], (
        f"file_path ai_activity artifact resolving operator_authorized was "
        f"not suppressed. result={result}"
    )


def test_build_analyze_payload_suppresses_operator_authorized_ai_activity_via_cwd():
    """A bash-type ai_activity event has no meaningful file-path target (its
    target_value is a shell command, not a path); provenance must resolve via
    the event's cwd instead. A cwd inside an authorized location suppresses
    the event even though the flagged command itself targets an
    external-looking host (Spec #302's single-resolution-axis design).

    DoD trace: DOD-21.
    """
    analyzer = _import_analyzer()
    operator_cwd = str(Path.home() / "dev" / "example-agent")
    event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Bash',
            'target_type': 'bash',
            'target_value': 'curl -sf http://100.64.0.10:8642/health',
            'cwd': operator_cwd,
            'cloud_mcp_egress': 0,
            'secrets_path': 0,
            'subagent_spawn': 0,
            'network_command': 1,
        }),
    }

    def fake_resolve(*args, **kwargs):
        values = list(args) + list(kwargs.values())
        if any(v == operator_cwd for v in values):
            return "operator_authorized"
        return "none"

    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert result == [], (
        f"bash ai_activity artifact resolving operator_authorized VIA CWD "
        f"was not suppressed (cwd={operator_cwd!r}). result={result}"
    )


def test_build_analyze_payload_keeps_no_provenance_ai_activity():
    """An ai_activity event whose provenance resolves to 'none' is kept — it
    is exactly the no-provenance residue the suppression gate exists to
    surface.

    DoD trace: DOD-22.
    """
    analyzer = _import_analyzer()
    event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Bash',
            'target_type': 'bash',
            'target_value': 'python3 -m http.server 8000',
            'cwd': '/tmp/scratch-example',
            'cloud_mcp_egress': 0,
            'secrets_path': 0,
            'subagent_spawn': 0,
            'network_command': 1,
        }),
    }
    fake_resolve = lambda *a, **kw: "none"
    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert len(result) == 1, (
        f"No-provenance ai_activity event was dropped; expected it to be "
        f"kept. result={result}"
    )
    assert 'http.server' in str(result[0]), (
        f"Kept event does not contain expected artifact. result={result}"
    )


def test_build_analyze_payload_keeps_event_when_resolve_provenance_raises():
    """If resolve_provenance raises for any reason, the gate must fail OPEN —
    keep the artifact rather than silently dropping a finding because the
    resolver broke.

    DoD trace: DOD-23 (adversarial resilience, fail-open).
    """
    analyzer = _import_analyzer()
    event = {
        'source': 'port_map_collector',
        'data': json.dumps({
            'diff': [
                {'ip': '100.64.0.20', 'port': 9999, 'proto': 'tcp',
                 'status': 'unexpected', 'exposure': 'tailnet'},
            ]
        }),
    }

    def fake_resolve(*args, **kwargs):
        raise RuntimeError("simulated resolver crash")

    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])  # must not raise

    assert any('9999' in str(e) for e in result), (
        f"Event was dropped even though resolve_provenance raised; the gate "
        f"must fail OPEN (keep the artifact) on any resolver error. result={result}"
    )


def test_build_analyze_payload_calls_docker_snapshot_at_most_once_per_invocation():
    """The docker-published-ports snapshot (a subprocess-backed read) must be
    fetched AT MOST ONCE per build_analyze_payload invocation, not once per
    flagged artifact, to stay inside the daemon's analyze-cycle budget when
    many artifacts are flagged.

    Patches subprocess.run with a call-counter that recognizes a 'docker ps'
    invocation regardless of whether provenance.py reaches it via
    `import collector; collector.snapshot_docker_published_ports()` or
    `from collector import snapshot_docker_published_ports` — either style
    bottoms out in collector.py's own `subprocess.run(["docker", "ps", ...])`
    call, so patching subprocess.run itself is import-style-independent.

    DoD trace: DOD-24 (adversarial performance).
    """
    analyzer = _import_analyzer()

    events = []
    for port in (8001, 8002, 8003, 8004, 8005):
        events.append({
            'source': 'port_map_collector',
            'data': json.dumps({
                'diff': [{'ip': '100.64.0.30', 'port': port, 'proto': 'tcp',
                          'status': 'unexpected', 'exposure': 'tailnet'}]
            }),
        })

    docker_ps_call_count = 0

    def _counting_run(cmd, *args, **kwargs):
        nonlocal docker_ps_call_count
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "docker" in cmd_str and "ps" in cmd_str:
            docker_ps_call_count += 1
        # Benign, deterministic "nothing found" response for ANY subprocess
        # call (dpkg/systemctl/ss/docker) so no real system command ever
        # executes and every artifact resolves quickly and identically.
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout=b"", stderr=b"")

    with unittest.mock.patch('subprocess.run', side_effect=_counting_run):
        result = analyzer.build_analyze_payload(events)

    assert docker_ps_call_count <= 1, (
        f"docker ps was invoked {docker_ps_call_count} times for 5 flagged "
        f"port artifacts; expected <=1 (fetched once per invocation, not "
        f"once per artifact). result={result}"
    )


def test_observation_grounding_neutralizes_ungrounded_file_path(tmp_archive_db):
    """LLM observation names a file path (/etc/shadow) absent from the evidence.

    DoD trace: DOD-10 (file-path artifact coverage).

    Setup: an ai_activity event where a Read tool accessed a config file
    (config.yaml). The LLM's evidence genuinely overlaps rendered_facts
    (Read/tool/config.yaml/secrets_path tokens), but the observation
    separately fabricates a claim about '/etc/shadow' being read — a file
    path absent from both the evidence and the facts.

    Asserts the finding IS neutralized, covering the file-path artifact type
    (one of the four kinds the spec names: port, protocol, service, path).
    """
    analyzer = _import_analyzer()

    config_read_event = {
        "source": "ai_activity",
        "data": json.dumps({
            "tool_name": "Read",
            "target_value": "/home/user/dev/app/config.yaml",
            "cloud_mcp_egress": 0,
            "secrets_path": 1,
            "subagent_spawn": 0,
            "network_command": 0,
        }),
    }

    fabricated_shadow_fields = {
        "observation": "The file /etc/shadow was read, exposing system password hashes.",
        "evidence": "Read tool accessed /home/user/dev/app/config.yaml (secrets_path=1)",
        "basis": "OBSERVED",
        "confidence": 0.9,
        "severity": "critical",
        "matches_baseline": "no",
        "recommendation": "Immediately audit access to /etc/shadow.",
    }

    mock_resp = _make_mock_llm_json_response(fabricated_shadow_fields)

    with patch("urllib.request.urlopen", return_value=mock_resp):
        result = analyzer.analyze_events([config_read_event], archive_db=tmp_archive_db)

    assert result["severity"] == "none", (
        f"Ungrounded observation naming '/etc/shadow' (absent from evidence) "
        f"was NOT neutralized — severity is {result['severity']!r}, expected "
        f"'none'. Full result: {result}"
    )
    assert "neutralized" in result["observation"].lower(), (
        f"Neutralized observation text missing 'neutralized' keyword. "
        f"Got: {result['observation']!r}."
    )


# ---------------------------------------------------------------------------
# Spec #306 (trust engine Phase 3) — integrity re-check surfaces through the
# gate unchanged (no code change required, DOD-26 pins the suppression
# tuples) + per-invocation dpkg --verify caching threaded through
# build_analyze_payload -> _ai_activity_provenance_suppressed -> resolve_
# provenance(verify_cache=...).
# ---------------------------------------------------------------------------

def test_build_analyze_payload_keeps_ai_activity_with_integrity_broken_provenance():
    """An ai_activity artifact whose provenance resolves to the NEW
    'integrity_broken' tier (Spec #306) is KEPT/surfaced — not suppressed.

    'integrity_broken' is not in either suppression tuple by construction
    (DOD-26 pins both tuples at exactly their current 2-element form) — a
    dpkg-owned binary that was trusted but has since been tampered with must
    surface as the highest-signal finding it is, not be silently swallowed
    the way a plain 'sudo_installed' artifact would be.

    DoD trace: DOD-20 (composition, gate surfaces).
    """
    analyzer = _import_analyzer()
    tampered_path = str(Path.home() / "usr-like" / "tampered-binary")
    event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Bash',
            'target_type': 'file_path',
            'target_value': tampered_path,
            'cwd': str(Path.home()),
            'cloud_mcp_egress': 0,
            'secrets_path': 0,
            'subagent_spawn': 0,
            'network_command': 1,
        }),
    }
    fake_resolve = lambda *a, **kw: "integrity_broken"
    with _patch_resolve_provenance(analyzer, fake_resolve):
        result = analyzer.build_analyze_payload([event])
    assert len(result) == 1, (
        f"ai_activity artifact resolving 'integrity_broken' was suppressed; "
        f"expected it to be KEPT (integrity_broken is not in either "
        f"suppression tuple by construction). result={result}"
    )
    assert 'tampered-binary' in str(result[0]), (
        f"Kept event does not contain the expected artifact. result={result}"
    )


def test_build_analyze_payload_caches_dpkg_verify_per_package_per_invocation():
    """dpkg --verify <pkg> is invoked AT MOST ONCE per package, per
    build_analyze_payload invocation, even when multiple ai_activity
    artifacts resolve to DIFFERENT files owned by the SAME package (Spec
    #306 per-invocation verify caching, mirrors the existing
    docker-snapshot-once pattern).

    Uses the REAL provenance.resolve_provenance (NOT mocked via
    _patch_resolve_provenance) with subprocess.run mocked at the dpkg
    boundary, so this proves the actual verify_cache wiring through
    build_analyze_payload -> _ai_activity_provenance_suppressed ->
    resolve_provenance(verify_cache=...) — not just a faked tier.

    DoD trace: DOD-21 (composition, performance). Fails pre-implementation
    (verify_call_count stays 0 — no integrity check exists yet to invoke
    `dpkg --verify` at all — never reaching 1).
    """
    analyzer = _import_analyzer()

    events = []
    for tool_name in ("toolA", "toolB", "toolC"):
        target_path = f"/usr/bin/{tool_name}"
        events.append({
            'source': 'ai_activity',
            'data': json.dumps({
                'tool_name': 'Read',
                'target_type': 'file_path',
                'target_value': target_path,
                'cwd': '/home/example',
                'cloud_mcp_egress': 0,
                'secrets_path': 1,
                'subagent_spawn': 0,
                'network_command': 0,
            }),
        })

    verify_call_count = [0]

    def _counting_run(cmd, *args, **kwargs):
        cmd_str = cmd if isinstance(cmd, str) else " ".join(str(c) for c in cmd)
        if "--verify" in cmd_str:
            verify_call_count[0] += 1
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        if "dpkg" in cmd_str:
            # Every artifact's file resolves to the SAME owning package.
            return subprocess.CompletedProcess(
                cmd, 0, stdout=b"samepkg: /usr/bin/toolA\n", stderr=b"")
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"not mocked")

    with unittest.mock.patch('subprocess.run', side_effect=_counting_run):
        result = analyzer.build_analyze_payload(events)

    assert result == [], (
        f"expected all 3 artifacts suppressed (dpkg-owned, sudo_installed, "
        f"clean verify); result={result}"
    )
    assert verify_call_count[0] == 1, (
        f"dpkg --verify was invoked {verify_call_count[0]} times for 3 "
        f"ai_activity artifacts owned by the SAME package in one "
        f"build_analyze_payload invocation; expected EXACTLY 1 "
        f"(per-invocation caching keyed by package name — Spec #306 "
        f"verify_cache)."
    )


# ---------------------------------------------------------------------------
# Spec #307 (trust engine Phase 4: causal enrichment of the residue) — NEW
# tests for `_get_actor_chain`, `_redact_bash_target`, the bounding constants
# `_ACTOR_CHAIN_MAX_EVENTS` / `_ACTOR_CHAIN_LOOKBACK_ROWS`, and the
# analyzer-side `provenance_reason` / `actor_chain` / `process_lineage`
# enrichment wiring in `build_analyze_payload` / `_render_events_for_prompt`.
#
# DoD coverage:
#   test_actor_chain_redacts_bash_args                            -> DOD-19/32 (no-secret composition)
#   test_enrichment_failure_does_not_drop_residual_artifact       -> DOD-21 (fail-safe)
#   test_actor_chain_capped_at_max_events                         -> DOD-17 (bounded)
#   test_get_actor_chain_retrieves_same_session_preceding_events  -> DOD-3/23
#   test_render_events_for_prompt_includes_provenance_reason      -> DOD-9/10/11/12/28
#   test_render_events_for_prompt_includes_actor_chain            -> DOD-15/16/29
#   test_render_events_for_prompt_includes_process_lineage        -> DOD-13/14/30
#   test_enrichment_only_runs_on_residue_not_suppressed_artifacts -> DOD-31 (HARD composition pin)
#
# All 8 tests MUST FAIL before analyzer.py implements `_get_actor_chain`,
# `_redact_bash_target`, the two bounding constants, and the
# provenance_reason/actor_chain/process_lineage enrichment wiring — either an
# AttributeError (the new symbol is absent) or an AssertionError (enrichment
# not yet attached/rendered), never a typo/import error.
#
# API CONTRACT this test file establishes (TDD: tests define the interface
# the implementer builds against — these signatures are NOT pinned by any
# spec grounding table entry, only the symbol NAMES are):
#
#   def _get_actor_chain(db_path, session_id: str, before_id: int) -> list[dict]
#       Bounded, capped query over the `events` table (source='ai_activity'):
#       same session_id, id < before_id, chronological (ascending id) order,
#       returns a list of the PARSED `data` JSON blobs (unredacted — redaction
#       is applied by the caller via `_redact_bash_target`, mirroring how the
#       existing evidence-grounding blocks in analyze_events keep resolution
#       and safety-filtering as separate steps).
#
#   def _redact_bash_target(tool_name: str, target_value: str) -> str
#       For tool_name == 'Bash': returns the program token(s) only (mirrors
#       authtap.py's `_parse_sudo_line` exe-path-only redaction discipline) —
#       'sudo <program>' keeps two tokens (the sudo wrapper is not itself the
#       program), anything else keeps only the first whitespace token. For
#       any other tool_name: target_value is returned UNCHANGED (Read/Write/
#       Edit targets are already just a path, nothing to redact).
# ---------------------------------------------------------------------------

def _seed_ai_activity_event(
    db_path, session_id: str, tool_name: str = "Read",
    target_value: str = "/tmp/example", **extra_fields,
) -> int:
    """Insert one ai_activity event row directly via SQL into an isolated
    bastion.db (built by the `tmp_bastion_db` fixture), mirroring the real
    ai_collector.py event shape — `session_id` lives INSIDE the JSON `data`
    blob (per `ai_collector._parse_tool_use_record`), not a separate column.

    Returns the inserted row's `id` (the events table's AUTOINCREMENT
    primary key) for use as an anchor/`before_id` in the actor-chain tests.
    """
    data = {
        "tool_name": tool_name,
        "target_type": "bash" if tool_name == "Bash" else "file_path",
        "target_value": target_value,
        "cwd": "/tmp",
        "session_id": session_id,
        "cloud_mcp_egress": 0,
        "secrets_path": 0,
        "subagent_spawn": 0,
        "network_command": 0,
    }
    data.update(extra_fields)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
        ("ai_activity", "tool_use", json.dumps(data)),
    )
    conn.commit()
    row_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.close()
    return row_id


def test_actor_chain_redacts_bash_args(tmp_bastion_db):
    """The actor_chain built by `_get_actor_chain`, once each entry's Bash
    command is passed through `_redact_bash_target`, surfaces the program
    token only — the raw command arguments (here a fake secret token
    'secret=1', proving it's dropped rather than merely truncated) never
    appear. Mirrors authtap.py's sudo_command redaction discipline
    (executable token(s) only, arguments dropped).

    DoD trace: Spec #307 §3 "No secrets in the enrichment" (DOD-3, DOD-19,
    DOD-32). Fails pre-implementation: AttributeError — analyzer.py has no
    `_get_actor_chain` yet.
    """
    analyzer = _import_analyzer()
    session_id = "sess-redact-test"

    _seed_ai_activity_event(
        tmp_bastion_db, session_id, tool_name="Bash",
        target_value="curl -sf http://internal/health --data secret=1",
    )
    anchor_id = _seed_ai_activity_event(
        tmp_bastion_db, session_id, tool_name="Bash",
        target_value="python3 -m http.server 8000",
    )

    chain = analyzer._get_actor_chain(
        db_path=tmp_bastion_db, session_id=session_id, before_id=anchor_id,
    )
    assert len(chain) >= 1, (
        f"expected at least the one seeded preceding same-session event; got {chain!r}"
    )

    redacted = [
        analyzer._redact_bash_target(entry.get("tool_name", ""), entry.get("target_value", ""))
        for entry in chain
    ]
    assert not any("secret=1" in r for r in redacted), (
        f"redacted actor_chain still leaks the raw secret argument 'secret=1': {redacted!r}"
    )
    assert any(r == "curl" for r in redacted), (
        f"redacted actor_chain dropped the program token 'curl' entirely — expected "
        f"it PRESERVED (args-only redaction, not whole-entry suppression): {redacted!r}"
    )


def test_actor_chain_redacts_non_bash_tool_targets():
    """A preceding WebFetch/WebSearch action's raw URL/query can carry a secret
    (a ?token=, an API key pasted into a query). The actor_chain must NOT leak
    it — only filesystem PATHS (Read/Write/Edit) pass through; every other
    non-Bash target is dropped to the tool name only. Spec #307 post-audit fix:
    a Bash-only redaction let a WebFetch token reach the LLM-facing facts.
    """
    analyzer = _import_analyzer()
    chain = [
        {"tool_name": "WebFetch", "target_type": "url",
         "target_value": "https://api.example.com/data?token=SECRET_ZZZ"},
        {"tool_name": "WebSearch", "target_type": "url",
         "target_value": "how to rotate SECRET_ZZZ safely"},
        {"tool_name": "Read", "target_type": "file_path",
         "target_value": "/home/user/.config/thing"},
        {"tool_name": "Bash", "target_type": "bash",
         "target_value": "curl -sf http://h/x --data k=SECRET_ZZZ"},
    ]
    rendered = analyzer._format_actor_chain(chain)
    assert "SECRET_ZZZ" not in rendered, (
        f"actor_chain leaked a secret from a non-Bash target: {rendered!r}"
    )
    # the causal SEQUENCE is still conveyed, and a real file path still shows
    assert "WebFetch" in rendered and "WebSearch" in rendered and "Bash" in rendered
    assert "/home/user/.config/thing" in rendered
    # direct: a risky non-Bash target is dropped; a real path survives; a Bash
    # program token survives without its args
    assert analyzer._redact_bash_target("WebFetch", "https://x?token=SECRET_ZZZ", "url") == ""
    assert analyzer._redact_bash_target(
        "Read", "/home/user/.config/thing", "file_path"
    ) == "/home/user/.config/thing"
    assert "SECRET_ZZZ" not in analyzer._redact_bash_target(
        "Bash", "curl --data k=SECRET_ZZZ", "bash"
    )


def test_enrichment_failure_does_not_drop_residual_artifact():
    """FAIL-SAFE: if the new enrichment machinery (`explain_provenance`,
    `port_listener_lineage`, `_get_actor_chain`) raises for any reason, the
    residual (non-suppressed) artifact must STILL appear in the
    build_analyze_payload result — enrichment is advisory decoration, never
    a gate that can drop a finding, and build_analyze_payload itself must
    never raise.

    DoD trace: Spec #307 §3 "Fail-safe / bounded" (DOD-21). Fails
    pre-implementation: AttributeError — analyzer.provenance has no
    `explain_provenance` yet.
    """
    analyzer = _import_analyzer()
    port_event = {
        'source': 'port_map_collector',
        'data': json.dumps({'diff': [
            {'ip': '100.64.0.80', 'port': 7777, 'proto': 'tcp',
             'status': 'unexpected', 'exposure': 'tailnet'},
        ]}),
    }
    ai_event = {
        'source': 'ai_activity',
        'data': json.dumps({
            'tool_name': 'Bash', 'target_type': 'bash',
            'target_value': 'python3 -m http.server 8000',
            'cwd': '/tmp/scratch-enrichment-fail',
            'cloud_mcp_egress': 0, 'secrets_path': 0, 'subagent_spawn': 0,
            'network_command': 1,
        }),
    }
    fake_resolve = lambda *a, **kw: "none"  # residue — never suppressed

    def _raise(*args, **kwargs):
        raise RuntimeError("simulated enrichment crash")

    with _patch_resolve_provenance(analyzer, fake_resolve), \
         unittest.mock.patch.object(
             analyzer.provenance, "explain_provenance", side_effect=_raise), \
         unittest.mock.patch.object(
             analyzer.provenance, "port_listener_lineage", side_effect=_raise), \
         unittest.mock.patch.object(
             analyzer, "_get_actor_chain", side_effect=_raise):
        result = analyzer.build_analyze_payload([port_event, ai_event])  # must not raise

    assert any('7777' in str(e) for e in result), (
        f"port artifact dropped when enrichment raised; expected it to STILL "
        f"surface (fail-safe). result={result!r}"
    )
    assert any('http.server' in str(e) for e in result), (
        f"ai_activity artifact dropped when enrichment raised; expected it to "
        f"STILL surface (fail-safe). result={result!r}"
    )


def test_actor_chain_capped_at_max_events(tmp_bastion_db):
    """A session with far MORE preceding same-session events than
    `_ACTOR_CHAIN_MAX_EVENTS` still returns a chain no longer than the cap —
    the bounded-lookback constraint (Spec #307 hard cap) must be enforced by
    the query itself, not left to the caller to truncate.

    DoD trace: DOD-17 (behavior, bounded). Fails pre-implementation:
    AttributeError — analyzer.py has no `_ACTOR_CHAIN_MAX_EVENTS` yet.
    """
    analyzer = _import_analyzer()
    session_id = "sess-cap-test"

    n_seeded = analyzer._ACTOR_CHAIN_MAX_EVENTS + 10
    for i in range(n_seeded):
        _seed_ai_activity_event(
            tmp_bastion_db, session_id, tool_name="Read", target_value=f"/tmp/file{i}",
        )
    anchor_id = _seed_ai_activity_event(
        tmp_bastion_db, session_id, tool_name="Bash",
        target_value="python3 -m http.server 8000",
    )

    chain = analyzer._get_actor_chain(
        db_path=tmp_bastion_db, session_id=session_id, before_id=anchor_id,
    )

    assert len(chain) <= analyzer._ACTOR_CHAIN_MAX_EVENTS, (
        f"actor chain length {len(chain)} exceeds the cap "
        f"_ACTOR_CHAIN_MAX_EVENTS={analyzer._ACTOR_CHAIN_MAX_EVENTS}; seeded "
        f"{n_seeded} preceding same-session events — the query must be HARD-capped."
    )


def test_get_actor_chain_retrieves_same_session_preceding_events(tmp_bastion_db):
    """`_get_actor_chain` returns ONLY the same-session, STRICTLY-preceding
    (by row id) events, in chronological (ascending id) order — never a
    different session's event, and never an event AFTER the anchor.

    DoD trace: DOD-3, DOD-23. Fails pre-implementation: AttributeError —
    analyzer.py has no `_get_actor_chain` yet.
    """
    analyzer = _import_analyzer()
    session_a = "session-A"
    session_b = "session-B"

    _seed_ai_activity_event(
        tmp_bastion_db, session_a, tool_name="Read", target_value="/tmp/before1",
    )
    _seed_ai_activity_event(
        tmp_bastion_db, session_a, tool_name="Write", target_value="/tmp/before2",
    )

    # A DIFFERENT session's event, interleaved — must NEVER appear in
    # session_a's chain.
    _seed_ai_activity_event(
        tmp_bastion_db, session_b, tool_name="Bash",
        target_value="curl http://other-session-must-not-leak",
    )

    anchor_id = _seed_ai_activity_event(
        tmp_bastion_db, session_a, tool_name="Bash",
        target_value="python3 -m http.server 8000",
    )

    # A same-session event AFTER the anchor — must NOT be included (strictly
    # preceding only).
    _seed_ai_activity_event(
        tmp_bastion_db, session_a, tool_name="Read", target_value="/tmp/after1",
    )

    chain = analyzer._get_actor_chain(
        db_path=tmp_bastion_db, session_id=session_a, before_id=anchor_id,
    )

    chain_targets = [c.get("target_value") for c in chain]
    assert chain_targets == ["/tmp/before1", "/tmp/before2"], (
        f"actor chain {chain_targets!r} did not return exactly the two "
        f"SAME-session, STRICTLY-preceding events in chronological order "
        f"(expected ['/tmp/before1', '/tmp/before2'])."
    )
    assert not any("other-session-must-not-leak" in str(c) for c in chain), (
        f"actor chain leaked a DIFFERENT session's event: {chain!r}"
    )
    assert not any("after1" in str(c) for c in chain), (
        f"actor chain included an event AFTER the anchor row id: {chain!r}"
    )


def test_render_events_for_prompt_includes_provenance_reason():
    """A residual artifact carrying a `provenance_reason` value (attached by
    the Phase 4 enrichment) has that value literally present in the
    rendered LLM facts string — proving it's REAL rendering wiring, not
    just an existence grep. Covers BOTH pillars (port entry-level,
    ai_activity data-level) in one test, per Spec #307's "both pillars" note.

    DoD trace: DOD-9, DOD-10, DOD-11, DOD-12, DOD-28. Fails
    pre-implementation: AssertionError — neither sentinel is rendered yet
    (the current _render_events_for_prompt never reads 'provenance_reason').
    """
    analyzer = _import_analyzer()
    port_sentinel = "PROVENANCE_REASON_SENTINEL_PORT_no_dpkg_no_repo_root_no_trust_event"
    ai_sentinel = "PROVENANCE_REASON_SENTINEL_AI_no_operator_repo_root_match"

    port_event = {
        'source': 'port_map_collector',
        'diff': [
            {'ip': '100.64.0.90', 'port': 6543, 'proto': 'tcp', 'status': 'unexpected',
             'exposure': 'tailnet', 'provenance_reason': port_sentinel},
        ],
    }
    ai_event = {
        'tool_name': 'Bash',
        'target_value': 'python3 -m http.server 8000',
        'cloud_mcp_egress': 0, 'secrets_path': 0, 'subagent_spawn': 0, 'network_command': 1,
        'provenance_reason': ai_sentinel,
    }

    rendered = analyzer._render_events_for_prompt([port_event, ai_event])

    assert port_sentinel in rendered, (
        f"port-pillar provenance_reason sentinel not present in rendered facts. "
        f"rendered={rendered!r}"
    )
    assert ai_sentinel in rendered, (
        f"ai_activity-pillar provenance_reason sentinel not present in rendered "
        f"facts. rendered={rendered!r}"
    )


def test_render_events_for_prompt_includes_actor_chain():
    """A residual ai_activity artifact carrying an `actor_chain` value (the
    short preceding same-session action sequence, Phase 4 enrichment) has
    that value literally present in the rendered LLM facts string.

    DoD trace: DOD-15, DOD-16, DOD-29. Fails pre-implementation:
    AssertionError — the sentinel is not rendered yet (the current
    _render_events_for_prompt never reads 'actor_chain').
    """
    analyzer = _import_analyzer()
    sentinel = "ACTOR_CHAIN_SENTINEL_preceding_Read_config_yaml_then_Bash_ls"
    ai_event = {
        'tool_name': 'Bash',
        'target_value': 'python3 -m http.server 8000',
        'cloud_mcp_egress': 0, 'secrets_path': 0, 'subagent_spawn': 0, 'network_command': 1,
        'actor_chain': sentinel,
    }
    rendered = analyzer._render_events_for_prompt([ai_event])
    assert sentinel in rendered, (
        f"actor_chain sentinel not present in rendered facts. rendered={rendered!r}"
    )


def test_render_events_for_prompt_includes_process_lineage():
    """A residual port artifact carrying a `process_lineage` value (the
    listener's exe/ppid/cwd, Phase 4 enrichment) has that value literally
    present in the rendered LLM facts string.

    DoD trace: DOD-13, DOD-14, DOD-30. Fails pre-implementation:
    AssertionError — the sentinel is not rendered yet (the current
    _render_events_for_prompt never reads 'process_lineage').
    """
    analyzer = _import_analyzer()
    sentinel = "PROCESS_LINEAGE_SENTINEL_exe_usr_bin_python3_ppid_1_cwd_tmp"
    port_event = {
        'source': 'port_map_collector',
        'diff': [
            {'ip': '100.64.0.91', 'port': 6544, 'proto': 'tcp', 'status': 'unexpected',
             'exposure': 'tailnet', 'process_lineage': sentinel},
        ],
    }
    rendered = analyzer._render_events_for_prompt([port_event])
    assert sentinel in rendered, (
        f"process_lineage sentinel not present in rendered facts. rendered={rendered!r}"
    )


def test_enrichment_only_runs_on_residue_not_suppressed_artifacts():
    """HARD composition pin: enrichment (`explain_provenance`) must run
    ZERO times for a SUPPRESSED artifact and EXACTLY ONCE for a KEPT
    (residual) artifact in the same build_analyze_payload invocation —
    enrichment decorates the residue, it never runs on what the Phase 1-3
    suppression gate already dropped.

    Uses `_patch_resolve_provenance` so one port artifact resolves
    'operator_authorized' (suppressed) and a second resolves 'none' (kept).

    DoD trace: DOD-31 (HARD-required composition pin). Fails
    pre-implementation: AttributeError — analyzer.provenance has no
    `explain_provenance` yet.
    """
    analyzer = _import_analyzer()
    suppressed_port = 8642
    kept_port = 9999

    def fake_resolve(*args, **kwargs):
        return "operator_authorized" if kwargs.get("port") == suppressed_port else "none"

    events = [{
        'source': 'port_map_collector',
        'data': json.dumps({'diff': [
            {'ip': '100.64.0.92', 'port': suppressed_port, 'proto': 'tcp',
             'status': 'unexpected', 'exposure': 'tailnet'},
            {'ip': '100.64.0.93', 'port': kept_port, 'proto': 'tcp',
             'status': 'unexpected', 'exposure': 'tailnet'},
        ]}),
    }]

    call_count = [0]

    def _counting_explain(*args, **kwargs):
        call_count[0] += 1
        return {"tier": "none", "reason": "test-reason"}

    with _patch_resolve_provenance(analyzer, fake_resolve), \
         unittest.mock.patch.object(
             analyzer.provenance, "explain_provenance", side_effect=_counting_explain):
        result = analyzer.build_analyze_payload(events)

    assert call_count[0] == 1, (
        f"explain_provenance was called {call_count[0]} times; expected EXACTLY "
        f"1 (zero for the suppressed authorized port {suppressed_port}, exactly "
        f"one for the kept no-provenance port {kept_port}). Enrichment must run "
        f"ONLY on post-suppression residue, never on suppressed artifacts. "
        f"result={result!r}"
    )

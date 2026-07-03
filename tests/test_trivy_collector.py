"""
test_trivy_collector.py — TDD tests for Bastion Trivy CVE-scan pillar (Spec #253).

DoD coverage:
  test_parser_critical_fixable_yields_event   -> DOD-7
  test_parser_low_severity_dropped            -> DOD-8
  test_parser_medium_severity_dropped         -> DOD-9
  test_parser_high_unfixable_dropped          -> DOD-10
  test_parser_high_fixable_yields_event       -> DOD-11
  test_parser_event_fields_complete           -> DOD-12
  test_artifact_dedup_key_format              -> DOD-13
  test_build_analyze_payload_trivy_is_salient -> DOD-17
  test_render_events_trivy_cve_fact           -> DOD-18

All parser tests MUST FAIL before trivy_collector.py exists (ModuleNotFoundError).
test_artifact_dedup_key_format MUST FAIL before the trivy branch is added to
  daemon._artifact_dedup_key (currently falls to else: "other:trivy:...").
test_build_analyze_payload_trivy_is_salient MUST FAIL before the trivy branch
  is added to analyzer.build_analyze_payload (else branch nests severity under
  "data", so result[0].get("severity") returns None not "HIGH").
test_render_events_trivy_cve_fact MUST FAIL before the trivy branch is added to
  analyzer._render_events_for_prompt (else branch uses "EVENT (source=trivy):..."
  which does not include the literal string "FIXABLE CVE").

Key salience invariants tested:
  - CRITICAL + fixable -> 1 event (salient)
  - HIGH + fixable     -> 1 event (salient)
  - LOW  + fixable     -> dropped (below threshold)
  - MEDIUM + fixable   -> dropped (below threshold)
  - HIGH + unfixable (FixedVersion absent) -> dropped (not actionable)
  - Dedup key: "trivy:<image>:<cve_id>"
"""

import json
import sys
from pathlib import Path

BASTION_REPO = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Module import helpers
# ---------------------------------------------------------------------------

def _import_trivy_collector():
    """Import trivy_collector module from bastion repo.

    Raises ModuleNotFoundError if trivy_collector.py is absent — expected in
    TDD red state (tests 1-6 below).
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "trivy_collector":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import trivy_collector
    return trivy_collector


def _import_analyzer():
    """Import analyzer module from bastion repo.

    Safe to call repeatedly; clears the cached module before each import so
    tests see a fresh state when analyzer.py is modified between runs.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "analyzer":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import analyzer
    return analyzer


def _import_daemon():
    """Import daemon module from bastion repo.

    daemon.py is safe to import in test context: BackgroundScheduler is
    instantiated at module level but .start() is only called inside main(),
    and Flask binds no port until _run_server() is invoked.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "daemon":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import daemon
    return daemon


# ---------------------------------------------------------------------------
# Shared fixture: synthetic Trivy JSON
# ---------------------------------------------------------------------------

def _make_trivy_json(
    severity: str,
    fixed_version: str,
    image: str = "test/image:latest",
    cve_id: str = "CVE-2022-1234",
) -> dict:
    """Build a minimal synthetic Trivy JSON scan result.

    Matches the confirmed Trivy v0.71.2 JSON shape:
      {"Results": [{"Target": ..., "Vulnerabilities": [{...}]}]}

    When fixed_version is "" the FixedVersion key is omitted entirely,
    matching real Trivy output for unfixable CVEs (absent key, not empty string).
    """
    vuln: dict = {
        "VulnerabilityID": cve_id,
        "Severity": severity,
        "PkgName": "libssl",
        "InstalledVersion": "1.0.0",
        "Title": "OpenSSL test vulnerability",
    }
    if fixed_version:
        vuln["FixedVersion"] = fixed_version
    # If fixed_version == "" we omit the key entirely — real Trivy behavior for unfixable

    return {
        "Results": [{
            "Target": image,
            "Class": "os-pkg",
            "Type": "debian",
            "Vulnerabilities": [vuln],
        }]
    }


# ---------------------------------------------------------------------------
# parse_trivy_results tests (DOD-7 through DOD-12)
# ---------------------------------------------------------------------------

def test_parser_critical_fixable_yields_event():
    """parse_trivy_results returns exactly 1 event for a CRITICAL+fixable CVE.

    DoD trace: DOD-7.
    CRITICAL severity with a non-empty FixedVersion is the canonical salient
    finding. The parser must extract one event dict per salient CVE.

    Fails pre-implementation: ModuleNotFoundError (trivy_collector.py absent).
    """
    tc = _import_trivy_collector()

    trivy_json = _make_trivy_json("CRITICAL", "1.0.1", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert len(result) == 1, (
        f"Expected 1 event for CRITICAL+fixable CVE, got {len(result)}. "
        "parse_trivy_results must return one dict per salient CVE."
    )
    assert result[0].get("severity") == "CRITICAL", (
        f"severity={result[0].get('severity')!r}, expected 'CRITICAL'."
    )


def test_parser_low_severity_dropped():
    """parse_trivy_results drops LOW severity CVEs even when a fix is available.

    DoD trace: DOD-8.
    LOW severity is below the salience threshold. Reporting them would drown
    real signals in noise. Salience requires HIGH or CRITICAL.

    Fails pre-implementation: ModuleNotFoundError.
    """
    tc = _import_trivy_collector()

    trivy_json = _make_trivy_json("LOW", "1.0.1", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert result == [], (
        f"Expected [] for LOW severity CVE, got {result!r}. "
        "LOW severity CVEs must be dropped regardless of fixability."
    )


def test_parser_medium_severity_dropped():
    """parse_trivy_results drops MEDIUM severity CVEs even when a fix is available.

    DoD trace: DOD-9.
    MEDIUM severity is below the salience threshold. Only HIGH/CRITICAL pass through.

    Fails pre-implementation: ModuleNotFoundError.
    """
    tc = _import_trivy_collector()

    trivy_json = _make_trivy_json("MEDIUM", "1.0.1", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert result == [], (
        f"Expected [] for MEDIUM severity CVE, got {result!r}. "
        "MEDIUM severity CVEs must be dropped regardless of fixability."
    )


def test_parser_high_unfixable_dropped():
    """parse_trivy_results drops HIGH CVEs when FixedVersion is absent.

    DoD trace: DOD-10.
    An unfixable HIGH CVE is not actionable — no patch exists yet. Reporting it
    without a remediation path adds noise without enabling response.
    Salience requires both HIGH/CRITICAL severity AND a non-empty FixedVersion.

    Fails pre-implementation: ModuleNotFoundError.
    """
    tc = _import_trivy_collector()

    # FixedVersion key omitted entirely (absent from dict) — real Trivy behavior
    trivy_json = _make_trivy_json("HIGH", "", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert result == [], (
        f"Expected [] for HIGH+unfixable CVE (FixedVersion absent), got {result!r}. "
        "HIGH CVEs without a FixedVersion are not actionable and must be dropped."
    )


def test_parser_high_fixable_yields_event():
    """parse_trivy_results returns 1 event for a HIGH+fixable CVE.

    DoD trace: DOD-11.
    HIGH severity with a non-empty FixedVersion is salient — a patch exists and
    the finding is actionable. The parser must keep this event.

    Fails pre-implementation: ModuleNotFoundError.
    """
    tc = _import_trivy_collector()

    trivy_json = _make_trivy_json("HIGH", "1.0.1", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert len(result) == 1, (
        f"Expected 1 event for HIGH+fixable CVE, got {len(result)}. "
        "HIGH severity with a non-empty FixedVersion must be kept."
    )
    assert result[0].get("severity") == "HIGH", (
        f"severity={result[0].get('severity')!r}, expected 'HIGH'."
    )


def test_parser_event_fields_complete():
    """parse_trivy_results event dict contains all 8 required fields.

    DoD trace: DOD-12.
    Each event dict must include the full set of fields needed by the analyzer,
    dedup logic, and DB writes: source, image, cve_id, severity, pkg_name,
    installed_version, fixed_version, title.

    Fails pre-implementation: ModuleNotFoundError.
    """
    tc = _import_trivy_collector()

    trivy_json = _make_trivy_json("CRITICAL", "1.0.1", image="test/image:latest")
    result = tc.parse_trivy_results(trivy_json, image="test/image:latest")

    assert len(result) == 1, (
        f"Expected 1 event for CRITICAL+fixable CVE, got {len(result)}."
    )
    event = result[0]
    required_fields = [
        "source",
        "image",
        "cve_id",
        "severity",
        "pkg_name",
        "installed_version",
        "fixed_version",
        "title",
    ]
    for field in required_fields:
        assert field in event, (
            f"Event dict missing required field '{field}'. "
            f"Got keys: {sorted(event.keys())}"
        )

    assert event["source"] == "trivy", (
        f"source={event['source']!r}, expected 'trivy'."
    )
    assert event["image"] == "test/image:latest", (
        f"image={event['image']!r}, expected 'test/image:latest'."
    )
    assert event["cve_id"] == "CVE-2022-1234", (
        f"cve_id={event['cve_id']!r}, expected 'CVE-2022-1234'."
    )
    assert event["fixed_version"] == "1.0.1", (
        f"fixed_version={event['fixed_version']!r}, expected '1.0.1'."
    )


# ---------------------------------------------------------------------------
# Dedup key test (DOD-13)
# ---------------------------------------------------------------------------

def test_artifact_dedup_key_format():
    """daemon._artifact_dedup_key returns 'trivy:<image>:<cve_id>' for trivy artifacts.

    DoD trace: DOD-13.
    The dedup key uniquely identifies a specific CVE finding on a specific image.
    Format: "trivy:<image>:<cve_id>"
    Example: "trivy:prom/prometheus:latest:CVE-2022-1234"

    Fails pre-implementation: daemon._artifact_dedup_key has no trivy branch; the
    artifact falls through to the 'else' clause which returns
    "other:trivy:{...}" — not matching the expected format.
    """
    daemon = _import_daemon()

    artifact = {
        "source": "trivy",
        "image": "prom/prometheus:latest",
        "cve_id": "CVE-2022-1234",
        "severity": "HIGH",
        "pkg_name": "libssl",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
        "title": "OpenSSL test vulnerability",
    }

    key = daemon._artifact_dedup_key(artifact)

    expected = "trivy:prom/prometheus:latest:CVE-2022-1234"
    assert key == expected, (
        f"_artifact_dedup_key returned {key!r}, expected {expected!r}. "
        "Trivy artifact dedup key must be 'trivy:<image>:<cve_id>'. "
        "The current else branch produces 'other:trivy:...' for unknown sources."
    )


# ---------------------------------------------------------------------------
# Analyzer integration tests (DOD-17, DOD-18)
# ---------------------------------------------------------------------------

def test_build_analyze_payload_trivy_is_salient():
    """build_analyze_payload treats a HIGH trivy event as salient with severity at top level.

    DoD trace: DOD-17.
    A trivy event with severity=HIGH must survive the saliency filter and appear
    in the returned list with severity accessible directly as result[0]["severity"],
    not nested under a "data" key.

    Fails pre-implementation: the current 'else' branch in build_analyze_payload
    returns [{"source": "trivy", "data": data_dict}]. The severity field is inside
    data_dict (nested), so result[0].get("severity") returns None instead of "HIGH".
    """
    analyzer = _import_analyzer()

    data_dict = {
        "source": "trivy",
        "image": "prom/prometheus:latest",
        "cve_id": "CVE-2022-1234",
        "severity": "HIGH",
        "pkg_name": "libssl",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
        "title": "OpenSSL test vulnerability",
    }
    events = [
        {
            "source": "trivy",
            "event_type": "cve_finding",
            "data": json.dumps(data_dict),
        }
    ]

    result = analyzer.build_analyze_payload(events)

    assert len(result) >= 1, (
        f"build_analyze_payload returned empty list for a HIGH trivy event. "
        "trivy events with HIGH/CRITICAL severity must be treated as salient."
    )
    assert result[0].get("severity") == "HIGH", (
        f"result[0].get('severity')={result[0].get('severity')!r}, expected 'HIGH'. "
        "The trivy branch must append the data dict directly so severity is at the "
        "top level of each returned item — not wrapped under a 'data' key. "
        "(Current else branch wraps as {'source': 'trivy', 'data': ...}.)"
    )


def test_render_events_trivy_cve_fact():
    """_render_events_for_prompt produces a 'FIXABLE CVE' line for trivy events.

    DoD trace: DOD-18.
    The rendered output must include the CVE ID, severity, package name, and image
    in a human-readable format prefixed with 'FIXABLE CVE'. The LLM receives this
    text as facts to analyze — it must be concrete and structured, not a raw JSON blob.

    Fails pre-implementation: the current 'else' branch in _render_events_for_prompt
    renders as "- EVENT (source=trivy): {event}". This string happens to contain the
    CVE ID, severity, and package name (from the dict repr), but does NOT contain the
    literal string "FIXABLE CVE" — so the final assertion fails even though the
    earlier three pass.
    """
    analyzer = _import_analyzer()

    event = {
        "source": "trivy",
        "image": "test/image:latest",
        "cve_id": "CVE-2022-9999",
        "severity": "CRITICAL",
        "pkg_name": "curl",
        "installed_version": "7.68.0",
        "fixed_version": "7.68.1",
        "title": "Curl test vulnerability",
    }

    rendered = analyzer._render_events_for_prompt([event])

    assert "CVE-2022-9999" in rendered, (
        f"CVE ID 'CVE-2022-9999' not found in rendered output: {rendered!r}. "
        "_render_events_for_prompt must include the CVE ID."
    )
    assert "CRITICAL" in rendered, (
        f"'CRITICAL' not found in rendered output: {rendered!r}. "
        "Severity must appear in the rendered output."
    )
    assert "curl" in rendered, (
        f"'curl' (pkg_name) not found in rendered output: {rendered!r}. "
        "Package name must appear in the rendered output."
    )
    assert "FIXABLE CVE" in rendered, (
        f"'FIXABLE CVE' not found in rendered output: {rendered!r}. "
        "_render_events_for_prompt must use 'FIXABLE CVE' prefix for trivy events. "
        "The current else branch produces '- EVENT (source=trivy): ...' which does "
        "not include this prefix."
    )

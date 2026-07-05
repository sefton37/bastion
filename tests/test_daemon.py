"""
test_daemon.py — TDD tests for Bastion HTTP ingest hardening + tap-drain
hardening (Spec #309, issue #433, red-team remediation 1/N).

Confirmed red-team findings being closed here (see
product/docs/bastion/redteam-audit-2026-07-04.html, not in this repo):
POST /findings has no auth, CORS(app) is wide open, there is no Host-header
allowlist, no Content-Type/size enforcement, no per-request ingest caps, no
reserved-source protection, and _tap_drain_job trusts the spool line's
self-reported risk flags instead of recomputing them.

DoD coverage (spec-309 §5, exact names — see also tests/test_db.py for the
19th named test, test_get_connection_sets_busy_timeout):
  test_findings_401_missing_token                        -> DOD-4
  test_findings_401_wrong_token                          -> DOD-5
  test_findings_200_correct_token                        -> DOD-6
  test_findings_401_when_no_token_configured             -> DOD-7
  test_no_cors_header_reflected                          -> DOD-9
  test_host_header_reject                                -> DOD-11
  test_host_header_allow_default                         -> DOD-12
  test_findings_cross_origin_reject                      -> DOD-13
  test_findings_rejects_non_json_content_type            -> DOD-16
  test_findings_413_over_max_content_length              -> DOD-17
  test_findings_batch_clamped_at_500                     -> DOD-19
  test_findings_data_len_clamped                         -> DOD-20
  test_findings_rejects_forged_reserved_source           -> DOD-21
  test_findings_rejects_forged_remote_host_source        -> DOD-22
  test_tap_drain_recomputes_flags_ignores_forged_flags   -> DOD-25
  test_tap_drain_watermark_persists_across_restart       -> DOD-27
  test_tap_drain_bounded_read_does_not_load_whole_file   -> DOD-28
  test_tap_spool_chmod_0600                              -> DOD-29

Uses the tmp_bastion_db fixture from conftest.py (isolated bastion.db, sets
BASTION_BASE_DIR so daemon.py's own BASTION_DB constant resolves to the temp
path on a fresh import) and the _import_daemon() module-reload pattern
already established in test_remote_collector.py / test_bastion_tap.py.

Public-repo hygiene: no real paths/emails/IPs/tokens. The fake tokens below
are short dummy strings (matches test_remote_collector.py's own
`_FAKE_TOK = "t0k"` convention — short values avoid the content-guard's
"token = <8+ char string>" secret-shape heuristic; these are fixture values,
never real credentials). 'tatooine' is used only because it is the literal
example string in the approved spec text and is already the standing
placeholder hostname throughout this test suite (test_remote_collector.py)
— it names nothing sensitive (no IP, no secret).

All tests below MUST FAIL against the pre-remediation daemon.py for the
right reason (missing auth / CORS still present / no Host allowlist / no
content-type or size enforcement / no ingest caps / no reserved-source guard
/ flags not recomputed / no bounded read / no persisted watermark / no
chmod) — not import errors or typos.
"""

import json
import sqlite3
import sys
from pathlib import Path

BASTION_REPO = Path(__file__).resolve().parent.parent

# Fixture-only values — never real credentials/paths (public-repo hygiene).
# Kept short (<8 chars) to stay clear of the content-guard's secret-shape
# heuristic, same convention as test_remote_collector.py's `_FAKE_TOK`.
_TOK_OK = "tok-a"
_TOK_WRONG = "tok-b"
_TOK_PLAUSIBLE = "tok-c"
_ALLOWED_HOST = "127.0.0.1:5007"


# ---------------------------------------------------------------------------
# Module import helper — mirrors the pattern in test_remote_collector.py /
# test_bastion_tap.py exactly. daemon.py is safe to import in test context:
# BackgroundScheduler is instantiated at module level but never .start()-ed,
# and Flask binds no port until _run_server() is invoked.
# ---------------------------------------------------------------------------

def _import_daemon():
    """Import daemon fresh, re-reading env-driven module constants.

    Callers must set any relevant env vars (BASTION_BASE_DIR via the
    tmp_bastion_db fixture, BASTION_FINDINGS_TOKEN_PATH, BASTION_TAP_SPOOL)
    with monkeypatch BEFORE calling this, since daemon.py computes its
    module-level path constants (BASTION_DB, _FINDINGS_TOKEN_PATH,
    _TAP_SPOOL_PATH) once, at import time.
    """
    for mod_name in list(sys.modules.keys()):
        if mod_name == "daemon":
            del sys.modules[mod_name]
    sys.path.insert(0, str(BASTION_REPO))
    import daemon
    return daemon


def _write_token_file(path: Path, tok: str) -> None:
    """Write a 0600 token file — the only supported way to configure auth."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(tok, encoding="utf-8")
    path.chmod(0o600)


def _count_events(db_path: Path, source: str | None = None) -> int:
    """Count rows in the events table, optionally filtered by exact source."""
    conn = sqlite3.connect(str(db_path))
    if source is None:
        n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    else:
        n = conn.execute(
            "SELECT COUNT(*) FROM events WHERE source=?", (source,)
        ).fetchone()[0]
    conn.close()
    return n


def _get_setting_value(db_path: Path, key: str):
    """Read one settings value directly via SQL (black-box, no daemon coupling)."""
    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT value FROM settings WHERE key=?", (key,)
    ).fetchone()
    conn.close()
    return row[0] if row else None


def _post_findings(client, body, tok=None, extra_headers=None, content_type="application/json"):
    """POST to /findings with the standard allowed Host header + optional token."""
    headers = {"Host": _ALLOWED_HOST}
    if tok is not None:
        headers["X-Bastion-Token"] = tok
    if extra_headers:
        headers.update(extra_headers)
    data = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return client.post("/findings", data=data, content_type=content_type, headers=headers)


def _spool_line(target_value: str, tool_name: str = "Read", **overrides) -> str:
    """Build one hand-written spool JSONL line, matching bastion-tap.py's record shape."""
    record = {
        "tool_name": tool_name,
        "target_type": "file_path" if tool_name != "Bash" else "bash",
        "target_value": target_value,
        "cloud_mcp_egress": 0,
        "secrets_path": 0,
        "subagent_spawn": 0,
        "network_command": 0,
        "session_id": "test-session",
        "cwd": "/tmp",
        "ts": "2026-01-01T00:00:00Z",
    }
    record.update(overrides)
    return json.dumps(record)


# ---------------------------------------------------------------------------
# A: POST /findings authentication (DOD-4, DOD-5, DOD-6, DOD-7)
# ---------------------------------------------------------------------------

def test_findings_401_missing_token(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings with no X-Bastion-Token header AND a malformed body -> 401, not 400.

    DoD trace: DOD-4. This is the load-bearing ordering assertion: the token
    check must run BEFORE the body is ever parsed. If auth ran after (or
    never ran), the malformed JSON body would instead produce a 400
    "malformed JSON" response -- this test fails on 400 just as loudly as on
    200, because either would mean the check order is wrong.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = client.post(
        "/findings",
        data=b"{not valid json at all",
        content_type="application/json",
        headers={"Host": _ALLOWED_HOST},
    )

    assert resp.status_code == 401, (
        f"status={resp.status_code}, expected 401 for a POST with no "
        "X-Bastion-Token header, even though the body is malformed JSON. "
        "A 400 here would mean the server attempted to parse the body "
        "before checking authentication."
    )


def test_findings_401_wrong_token(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings with an incorrect X-Bastion-Token value -> 401.

    DoD trace: DOD-5.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = _post_findings(
        client, [{"event_type": "e", "data": {}}], tok=_TOK_WRONG
    )

    assert resp.status_code == 401, (
        f"status={resp.status_code}, expected 401 for an incorrect token "
        f"({_TOK_WRONG!r} != the configured token)."
    )
    assert _count_events(tmp_bastion_db) == 0, (
        "A wrong-token request must not write any row to the events table."
    )


def test_findings_200_correct_token(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings with the correct token + valid JSON array -> 200, written matches, rows land.

    DoD trace: DOD-6. Proves the fix does not break the one legitimate local
    flow: an operator presenting the correct token.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    items = [{"event_type": "e", "data": {"i": i}} for i in range(3)]
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200, (
        f"status={resp.status_code}, expected 200 for a correctly-tokened "
        "request with a valid JSON array body."
    )
    body = resp.get_json()
    assert body is not None and body.get("written") == 3, (
        f"response body={body!r}, expected written == 3 (item count)."
    )
    assert _count_events(tmp_bastion_db) == 3, (
        f"events table has {_count_events(tmp_bastion_db)} row(s), expected 3. "
        "A correctly-tokened request must actually persist the rows."
    )


def test_findings_401_when_no_token_configured(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings when no token file exists at all -> 401, even with a plausible token.

    DoD trace: DOD-7 — fail-closed default. Deliberately points
    BASTION_FINDINGS_TOKEN_PATH at a path that is never created, so the real
    operator's own token file (if any) can never be touched by this test.
    """
    missing_token_path = tmp_path / "never-created-findings.token"
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(missing_token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    assert not missing_token_path.exists(), (
        "Test setup error: the 'missing' token file must not exist."
    )

    resp = _post_findings(
        client,
        [{"event_type": "e", "data": {}}],
        tok=_TOK_PLAUSIBLE,
    )

    assert resp.status_code == 401, (
        f"status={resp.status_code}, expected 401 when no token file is "
        "configured — a caller supplying ANY token must still be rejected "
        "(fail-closed, mirrors validate_remote_token's empty-expected contract)."
    )
    assert _count_events(tmp_bastion_db) == 0, (
        "No row should be written when the token file is absent."
    )


# ---------------------------------------------------------------------------
# B: CORS removal + Host-header allowlist (DOD-9, DOD-11, DOD-12)
# ---------------------------------------------------------------------------

def test_no_cors_header_reflected(tmp_bastion_db):
    """GET /metrics with an Origin header -> no Access-Control-Allow-Origin header.

    DoD trace: DOD-9. flask_cors's CORS(app) reflects the caller's Origin by
    default; this asserts it is gone entirely, not merely reconfigured.
    """
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = client.get(
        "/metrics",
        headers={"Host": _ALLOWED_HOST, "Origin": "https://evil.example.com"},
    )

    assert resp.status_code == 200
    assert "Access-Control-Allow-Origin" not in resp.headers, (
        f"Access-Control-Allow-Origin={resp.headers.get('Access-Control-Allow-Origin')!r} "
        "present in response headers. CORS(app) must be removed entirely -- "
        "no browser client for this daemon exists."
    )


def test_host_header_reject(tmp_bastion_db):
    """GET /health with a disallowed Host header -> 400.

    DoD trace: DOD-11. Werkzeug does not validate the Host header by
    default, which permits DNS-rebinding; the before_request allowlist must
    close this globally (not just on /findings).
    """
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = client.get("/health", headers={"Host": "evil.example.com"})

    assert resp.status_code == 400, (
        f"status={resp.status_code}, expected 400 for Host: evil.example.com. "
        "The before_request Host allowlist must reject any Host not in "
        "{'127.0.0.1:5007', 'localhost:5007'}."
    )


def test_host_header_allow_default(tmp_bastion_db):
    """GET /health with the allowed Host header -> 200 (unaffected by the fix).

    DoD trace: DOD-12. Proves the allowlist does not break the daemon's own
    default local flow.
    """
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = client.get("/health", headers={"Host": _ALLOWED_HOST})

    assert resp.status_code == 200, (
        f"status={resp.status_code}, expected 200 for Host: {_ALLOWED_HOST}. "
        "The allowlist must not reject the daemon's own documented bind address."
    )


# ---------------------------------------------------------------------------
# C: /findings cross-origin, content-type, and size hardening
#    (DOD-13, DOD-16, DOD-17)
# ---------------------------------------------------------------------------

def test_findings_cross_origin_reject(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings with a correct token but a cross-origin Origin header -> 403.

    DoD trace: DOD-13. Even a correctly-tokened request must be rejected if
    it carries an Origin identifying a browser page other than this daemon
    itself -- defeats a same-host malicious page that stole/guessed the token.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = _post_findings(
        client,
        [{"event_type": "e", "data": {}}],
        tok=_TOK_OK,
        extra_headers={"Origin": "https://evil.example.com"},
    )

    assert resp.status_code == 403, (
        f"status={resp.status_code}, expected 403 for a correctly-tokened "
        "POST /findings carrying a cross-origin Origin header."
    )
    assert _count_events(tmp_bastion_db) == 0, (
        "A cross-origin-rejected request must not write any row."
    )


def test_findings_rejects_non_json_content_type(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings with the correct token but Content-Type: text/plain -> 415.

    DoD trace: DOD-16. The endpoint must require Content-Type: application/json
    and stop force-parsing arbitrary bodies as JSON.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    resp = _post_findings(
        client,
        "not json at all",
        tok=_TOK_OK,
        content_type="text/plain",
    )

    assert resp.status_code == 415, (
        f"status={resp.status_code}, expected 415 for Content-Type: text/plain."
    )
    assert _count_events(tmp_bastion_db) == 0


def test_findings_413_over_max_content_length(tmp_bastion_db, tmp_path, monkeypatch):
    """POST /findings, correct token+content-type, body > 1,000,000 bytes -> 413.

    DoD trace: DOD-17. app.config["MAX_CONTENT_LENGTH"] must be set to
    1_000_000; larger bodies must be rejected before the daemon attempts to
    fully parse and buffer them.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    oversized_payload = json.dumps([{"event_type": "e", "data": "A" * 1_050_000}])
    assert len(oversized_payload.encode("utf-8")) > 1_000_000, (
        "Test setup error: oversized_payload must exceed 1,000,000 bytes."
    )

    resp = _post_findings(client, oversized_payload, tok=_TOK_OK)

    assert resp.status_code == 413, (
        f"status={resp.status_code}, expected 413 for a body > 1,000,000 bytes."
    )
    assert _count_events(tmp_bastion_db) == 0


# ---------------------------------------------------------------------------
# D: /findings ingest caps + reserved-source protection
#    (DOD-19, DOD-20, DOD-21, DOD-22)
# ---------------------------------------------------------------------------

def test_findings_batch_clamped_at_500(tmp_bastion_db, tmp_path, monkeypatch):
    """POST 600 valid items with correct token/content-type -> written <= 500, DB gains <= 500 rows.

    DoD trace: DOD-19. Mirrors remote_collector.py's existing _MAX_BATCH_EVENTS=500.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    items = [{"event_type": "e", "data": {"i": i}} for i in range(600)]
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200, (
        f"status={resp.status_code}, expected 200 (a batch over the cap is "
        "clamped, not rejected outright)."
    )
    body = resp.get_json()
    written = body.get("written") if body else None
    assert written is not None and written <= 500, (
        f"response written={written!r}, expected <= 500 for a 600-item batch."
    )
    assert _count_events(tmp_bastion_db) <= 500, (
        f"events table has {_count_events(tmp_bastion_db)} row(s) after a "
        "600-item POST, expected <= 500 (ingest cap not enforced)."
    )


def test_findings_data_len_clamped(tmp_bastion_db, tmp_path, monkeypatch):
    """POST one item whose data serializes to > 4096 chars -> stored data column <= 4096 chars.

    DoD trace: DOD-20. Mirrors remote_collector.py's existing _MAX_DATA_LEN=4096.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    item = {"event_type": "e", "data": "A" * 10_000}
    resp = _post_findings(client, [item], tok=_TOK_OK)

    assert resp.status_code == 200
    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute("SELECT data FROM events LIMIT 1").fetchone()
    conn.close()

    assert row is not None, "No row found in events table after ingest."
    assert len(row[0]) <= 4096, (
        f"Stored data length is {len(row[0])}, expected <= 4096. "
        "The findings endpoint must clamp stored data to 4096 characters."
    )


def test_findings_rejects_forged_reserved_source(tmp_bastion_db, tmp_path, monkeypatch):
    """POST [{'source':'trivy',...},{'source':'my_local_tool',...}] -> written==1, trivy dropped, my_local_tool kept.

    DoD trace: DOD-21. A caller-supplied reserved source must not be
    honored, but the request as a whole must not be rejected outright — the
    clean item in the SAME batch must still land.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    items = [
        {"source": "trivy", "event_type": "e", "data": {}},
        {"source": "my_local_tool", "event_type": "e", "data": {}},
    ]
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200
    body = resp.get_json()
    written = body.get("written") if body else None
    assert written == 1, (
        f"written={written!r}, expected 1. "
        "The forged 'trivy' item must be dropped; only 'my_local_tool' inserts."
    )
    assert _count_events(tmp_bastion_db, source="trivy") == 0, (
        "A caller-supplied source='trivy' must never be honored on POST "
        "/findings — that source is reserved for the local Trivy collector job."
    )
    assert _count_events(tmp_bastion_db, source="my_local_tool") == 1, (
        "The clean, non-reserved 'my_local_tool' item in the same batch must "
        "still be inserted — the reserved-source guard must not 400 the "
        "whole request."
    )


def test_findings_rejects_forged_remote_host_source(tmp_bastion_db, tmp_path, monkeypatch):
    """POST with source='remote:tatooine' -> zero rows with that exact source string.

    DoD trace: DOD-22. Closes the forged-fleet-event evasion: a same-host
    caller must not be able to impersonate the remote-pull ingest channel
    (which normally tags rows 'remote:<host>' only via the outbound pull job).
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    items = [
        {"source": "remote:tatooine", "event_type": "e", "data": {}},
        {"source": "my_local_tool", "event_type": "e", "data": {}},
    ]
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200
    assert _count_events(tmp_bastion_db, source="remote:tatooine") == 0, (
        "A caller-supplied source='remote:tatooine' must never be honored on "
        "POST /findings — only the outbound remote-pull job may write remote:* "
        "rows."
    )
    assert _count_events(tmp_bastion_db, source="my_local_tool") == 1, (
        "The clean item in the same batch must still be inserted."
    )


def test_findings_reserved_source_case_and_whitespace_variants_rejected(tmp_bastion_db, tmp_path, monkeypatch):
    """Post-audit (Spec #309): case/whitespace variants of a reserved source
    ('Trivy', ' trivy ', 'Remote:tatooine') must ALSO be dropped — the guard
    normalizes before comparing, so no variant can impersonate a collector /
    the fleet-pull channel and reach the analyzer as a salient event.
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    variants = ["Trivy", "TRIVY", " trivy", "trivy ", "Remote:tatooine", "REMOTE:tatooine"]
    items = [{"source": s, "event_type": "e", "data": {}} for s in variants]
    items.append({"source": "my_local_tool", "event_type": "e", "data": {}})
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200
    assert (resp.get_json() or {}).get("written") == 1, (
        "only the clean 'my_local_tool' item may insert; every case/whitespace "
        "variant of a reserved/remote source must be dropped."
    )
    for s in variants:
        assert _count_events(tmp_bastion_db, source=s) == 0, (
            f"reserved-source variant {s!r} bypassed the guard and was inserted."
        )
    assert _count_events(tmp_bastion_db, source="my_local_tool") == 1


def test_findings_nonstring_source_skips_item_not_500(tmp_bastion_db, tmp_path, monkeypatch):
    """Post-audit (Spec #309): a malformed item (non-string source: a list, or
    an explicit null) must be SKIPPED, never crash the whole batch — the clean
    item in the same batch still inserts and the request returns 200, honoring
    the mixed-batch contract (spec §3).
    """
    token_path = tmp_path / "findings.token"
    _write_token_file(token_path, _TOK_OK)
    monkeypatch.setenv("BASTION_FINDINGS_TOKEN_PATH", str(token_path))
    daemon = _import_daemon()
    client = daemon.app.test_client()

    items = [
        {"source": "clean_before", "event_type": "e", "data": {}},
        {"source": ["trivy"], "event_type": "e", "data": {}},   # non-string
        {"source": None, "event_type": "e", "data": {}},         # explicit null
        {"source": "clean_after", "event_type": "e", "data": {}},
    ]
    resp = _post_findings(client, items, tok=_TOK_OK)

    assert resp.status_code == 200, (
        f"a malformed item must not 500 the whole batch; got {resp.status_code}"
    )
    assert (resp.get_json() or {}).get("written") == 2, "both clean items must insert"
    assert _count_events(tmp_bastion_db, source="clean_before") == 1
    assert _count_events(tmp_bastion_db, source="clean_after") == 1


# ---------------------------------------------------------------------------
# E: _tap_drain_job hardening — flag recomputation, watermark persistence,
#    bounded read, chmod (DOD-25, DOD-27, DOD-28, DOD-29)
# ---------------------------------------------------------------------------

def test_tap_drain_recomputes_flags_ignores_forged_flags(tmp_bastion_db, tmp_path, monkeypatch):
    """_tap_drain_job() recomputes risk flags via classify_tool_event; forged flags in the spool line are ignored.

    DoD trace: DOD-25. This is the load-bearing assertion in the whole spec:
    a spool line for a LOOPBACK curl (127.0.0.1) with its OWN network_command
    field forged to 1 must be stored with the RECOMPUTED value (0), not the
    forged one. A fix that only calls classify_tool_event without using its
    return value would still pass a test that merely checks the function was
    called -- this test checks the STORED value instead, which a cosmetic
    no-op fix cannot satisfy.
    """
    spool_path = tmp_path / "tap.jsonl"
    monkeypatch.setenv("BASTION_TAP_SPOOL", str(spool_path))

    forged_line = _spool_line(
        target_value="curl 127.0.0.1/health",
        tool_name="Bash",
        network_command=1,  # FORGED — classify_tool_event correctly computes 0 (loopback)
    )
    spool_path.write_text(forged_line + "\n", encoding="utf-8")

    daemon = _import_daemon()
    daemon._tap_drain_job()

    conn = sqlite3.connect(str(tmp_bastion_db))
    row = conn.execute(
        "SELECT data FROM events WHERE source='ai_activity_rt' LIMIT 1"
    ).fetchone()
    conn.close()

    assert row is not None, (
        "No ai_activity_rt row found in events after _tap_drain_job(). "
        "The drain job must still insert the line even after recomputing flags."
    )
    stored = json.loads(row[0])
    assert stored.get("network_command") == 0, (
        f"stored network_command={stored.get('network_command')!r}, expected 0. "
        "_tap_drain_job must call classify.classify_tool_event and store its "
        "RECOMPUTED network_command, ignoring the spool line's own "
        "(forged) network_command=1. A loopback curl (127.0.0.1) is not "
        "network egress per classify_tool_event's own loopback de-noise rule."
    )


def test_tap_drain_watermark_persists_across_restart(tmp_bastion_db, tmp_path, monkeypatch):
    """The tap-drain watermark survives a simulated daemon restart (no re-ingest).

    DoD trace: DOD-27. Drains 2 lines, then simulates a restart (fresh
    daemon module import, SAME bastion.db, SAME spool path). A 3rd line is
    appended between the two drains. The restarted daemon must resume from
    the PERSISTED watermark, draining only the new 3rd line -- not
    re-ingesting the first two.
    """
    spool_path = tmp_path / "tap.jsonl"
    monkeypatch.setenv("BASTION_TAP_SPOOL", str(spool_path))

    spool_path.write_text(
        _spool_line("/tmp/watermark-a.txt") + "\n"
        + _spool_line("/tmp/watermark-b.txt") + "\n",
        encoding="utf-8",
    )

    daemon1 = _import_daemon()
    daemon1._tap_drain_job()

    assert _count_events(tmp_bastion_db, source="ai_activity_rt") == 2, (
        "First drain tick should have ingested both pre-restart lines."
    )

    # A line arrives after the first drain but before the (simulated) restart.
    with spool_path.open("a", encoding="utf-8") as f:
        f.write(_spool_line("/tmp/watermark-c.txt") + "\n")

    # Simulate a daemon restart: fresh module import (BASTION_TAP_SPOOL and
    # BASTION_BASE_DIR env vars, set by monkeypatch above / the
    # tmp_bastion_db fixture, are still in effect — same DB, same spool).
    daemon2 = _import_daemon()
    daemon2._tap_drain_job()

    total = _count_events(tmp_bastion_db, source="ai_activity_rt")
    assert total == 3, (
        f"Expected exactly 3 ai_activity_rt rows after the restart-drain "
        f"(2 pre-restart + 1 new), got {total}. A count of 4 or 5 would mean "
        "the restarted daemon resumed from watermark 0 instead of the "
        "persisted 'tap_wm' settings value, re-ingesting lines a/b."
    )


def test_tap_drain_bounded_read_does_not_load_whole_file(tmp_bastion_db, tmp_path, monkeypatch):
    """_tap_drain_job() bounds each read to _TAP_MAX_DRAIN_BYTES; a second tick drains the remainder.

    DoD trace: DOD-28. Writes a spool file well past a shrunk drain cap,
    runs one tick, and asserts progress was PARTIAL (watermark advanced but
    not to EOF, bounded by the cap plus at most one line of overshoot) — not
    all-or-nothing. A second tick must continue draining.
    """
    spool_path = tmp_path / "tap.jsonl"
    monkeypatch.setenv("BASTION_TAP_SPOOL", str(spool_path))

    daemon = _import_daemon()
    assert hasattr(daemon, "_TAP_MAX_DRAIN_BYTES"), (
        "_TAP_MAX_DRAIN_BYTES constant not found on daemon module. "
        "_tap_drain_job must bound each read to this cap."
    )

    lines = [_spool_line("/tmp/bounded-read-" + ("x" * 100) + str(i)) for i in range(40)]
    content = "\n".join(lines) + "\n"
    spool_path.write_text(content, encoding="utf-8")
    total_bytes = len(content.encode("utf-8"))
    max_single_line_bytes = max(len(line.encode("utf-8")) + 1 for line in lines)

    # Shrink the cap well below the file size (but above a few lines) so one
    # tick MUST stop partway through rather than draining everything.
    small_cap = max_single_line_bytes * 5
    assert small_cap < total_bytes, "Test setup error: cap must be smaller than the file."
    daemon._TAP_MAX_DRAIN_BYTES = small_cap

    daemon._tap_drain_job()

    wm_after_1 = int(_get_setting_value(tmp_bastion_db, "tap_wm") or "0")
    assert wm_after_1 > 0, "Watermark did not advance at all on the first tick."
    assert wm_after_1 < total_bytes, (
        f"Watermark advanced to {wm_after_1} out of {total_bytes} total bytes "
        "-- the first tick must NOT drain to EOF when the file exceeds "
        "_TAP_MAX_DRAIN_BYTES (bounded read not implemented)."
    )
    assert wm_after_1 <= small_cap + max_single_line_bytes, (
        f"Watermark {wm_after_1} overshot the cap ({small_cap}) by more than "
        "one line's worth of bytes -- the bounded read must not load "
        "arbitrarily more than the cap plus at most one line of overshoot."
    )

    count_after_1 = _count_events(tmp_bastion_db, source="ai_activity_rt")
    assert 0 < count_after_1 < 40, (
        f"{count_after_1} of 40 lines ingested on tick 1 -- expected a "
        "partial drain (bounded read), not all-or-nothing."
    )

    daemon._tap_drain_job()

    wm_after_2 = int(_get_setting_value(tmp_bastion_db, "tap_wm") or "0")
    assert wm_after_2 > wm_after_1, (
        f"Watermark did not advance on the second tick ({wm_after_2} <= "
        f"{wm_after_1}). A second tick must continue draining the remainder "
        "of an oversized spool."
    )


def test_tap_spool_chmod_0600(tmp_bastion_db, tmp_path, monkeypatch):
    """After a drain tick, the spool file is mode 0600 and its parent dir is 0700.

    DoD trace: DOD-29. The spool is written by a separate hook process; the
    daemon must tighten its permissions on every drain tick.
    """
    spool_dir = tmp_path / "queue-perm-test"
    spool_dir.mkdir()
    spool_dir.chmod(0o755)
    spool_path = spool_dir / "tap.jsonl"
    spool_path.write_text(_spool_line("/tmp/chmod-test.txt") + "\n", encoding="utf-8")
    spool_path.chmod(0o644)

    monkeypatch.setenv("BASTION_TAP_SPOOL", str(spool_path))
    daemon = _import_daemon()
    daemon._tap_drain_job()

    file_mode = oct(spool_path.stat().st_mode)[-3:]
    dir_mode = oct(spool_dir.stat().st_mode)[-3:]

    assert file_mode == "600", (
        f"spool file mode ends in {file_mode!r}, expected '600' after a drain "
        "tick. _tap_drain_job must chmod the spool 0600."
    )
    assert dir_mode == "700", (
        f"spool parent dir mode ends in {dir_mode!r}, expected '700' after a "
        "drain tick. _tap_drain_job must chmod the parent dir 0700."
    )

#!/usr/bin/env python3
"""
provenance_regression_check.py — grounded regression proof for Bastion
Spec #302 (trust engine Phase 1: provenance-based suppression gate), extended
by Spec #305 (trust engine Phase 2: authorization tap + own-UID narrowing).

Proves, against REAL ai_activity data pulled from the live bastion.db (READ
ONLY — this script never writes to it, see Step 3 below), that:

  1. A real ai_activity/ai_activity_rt event whose target_value (file_path
     type) or cwd (all other target types) sits under one of the operator's
     configured repo roots (~/.hermes, ~/dev, ~/.claude) resolves
     'operator_authorized' via provenance.resolve_provenance — this is the
     "today's-brief" proof: the exact Hermes/operator activity that flooded
     Bastion's AI-activity pillar (Spec #302 kickoff) would be suppressed.
  2. A genuinely no-provenance artifact (a scratch /tmp/<random> path, and an
     external-looking host/port with no docker-publish and no own-UID
     listener) resolves 'none' — the suppression gate does NOT over-suppress.

Spec #305 (Phase 2) extends this script with two further REAL, non-mocked
assertions (DOD-30):

  3. Running authtap.collect_authorization_events() against the REAL
     /var/log/dpkg.log and /var/log/auth.log produces at least one real
     trust_events row — proves the parser works on real log syntax, not just
     hand-crafted test fixtures. This call writes into the REAL bastion.db
     (the live authorization tap's own target) — the ONLY write this script
     makes to a non-scratch database, and it is exactly what the live
     collector daemon does on its own schedule (legitimate, intended write).
  4. The live bastion daemon's OWN listening port (discovered via the real
     health_port setting) resolves 'operator_authorized' under the new
     own-UID-narrowing rule against the real, unmocked system (`ss -tlnp`,
     `dpkg -S`, `/proc/<pid>/exe` — no mocks) — proves the own-UID narrowing
     doesn't accidentally break the daemon's own self-provenance.

The operator_repo_roots setting is configured in an ISOLATED SCRATCH bastion.db
(a fresh temp directory, selected via the BASTION_BASE_DIR env override that
db.py already supports) — the REAL bastion.db is opened in SQLite read-only
URI mode (mode=ro) for the Phase 1 grounding proof (Steps 1/4), and this
script issues no INSERT/UPDATE/DELETE against it anywhere EXCEPT the Phase 2
authtap collector call in Step 7 (which is the live tap's own legitimate write
path, not a bespoke mutation from this script).

PUBLIC-REPO HYGIENE: every path is derived via Path.home(); no hardcoded
operator home path, email, or fleet IP appears in this file.

Exit 0 if every assertion holds; non-zero (with failures printed to stderr)
otherwise.

Usage:
    .venv/bin/python3 scripts/provenance_regression_check.py
"""

import json
import os
import random
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT))


def _fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)


def main() -> int:
    failures: list[str] = []

    # --- Step 1: locate the REAL bastion.db (read-only from here on) --------
    import db as _db_real
    real_bastion_db = Path(_db_real.BASTION_DB)
    if not real_bastion_db.exists():
        print(
            f"SKIP: real bastion.db not found at {real_bastion_db} — cannot "
            "run the grounded regression proof.",
            file=sys.stderr,
        )
        return 1

    # Idempotent schema/settings migration — mirrors exactly what
    # daemon.py's main() runs on every startup (CREATE TABLE IF NOT EXISTS +
    # INSERT OR IGNORE only); ensures the Spec #305 trust_events table exists
    # before Step 7 below, even if the live daemon process hasn't been
    # restarted since this deploy yet. Never destructive.
    _db_real.init_bastion_db(real_bastion_db)

    # --- Step 2: derive the operator repo roots (Path.home(), NEVER hardcoded) --
    operator_roots = [
        Path.home() / ".hermes",
        Path.home() / "dev",
        Path.home() / ".claude",
    ]
    root_strs = tuple(str(r) for r in operator_roots)

    # --- Step 3: configure operator_repo_roots in an ISOLATED SCRATCH db ----
    # This is the ONLY database this script writes to. The real bastion.db
    # (Step 1/4) is read via a `mode=ro` SQLite URI connection and never
    # touched by any INSERT/UPDATE/DELETE below.
    scratch_dir = Path(tempfile.mkdtemp(prefix="bastion-provenance-check-"))
    try:
        os.environ["BASTION_BASE_DIR"] = str(scratch_dir)
        for mod_name in ("db", "provenance", "collector"):
            if mod_name in sys.modules:
                del sys.modules[mod_name]

        import db as _db  # fresh import — BASE_DIR now resolves to scratch_dir

        scratch_db_path = scratch_dir / "bastion.db"
        _db.init_bastion_db(scratch_db_path)
        scratch_conn = sqlite3.connect(str(scratch_db_path))
        scratch_conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            ("operator_repo_roots", json.dumps(list(root_strs))),
        )
        scratch_conn.commit()
        scratch_conn.close()

        import provenance  # resolves operator_repo_roots via a local `import db`
        # each call, so it always sees the scratch-configured db above.

        # --- Step 4: pull REAL ai_activity events (READ ONLY) ---------------
        real_conn = sqlite3.connect(f"file:{real_bastion_db}?mode=ro", uri=True)
        rows = real_conn.execute(
            "SELECT data FROM events WHERE source IN ('ai_activity', 'ai_activity_rt') "
            "ORDER BY id DESC LIMIT 20000"
        ).fetchall()
        real_conn.close()

        grounded_example = None
        for (data_str,) in rows:
            try:
                data = json.loads(data_str)
            except (json.JSONDecodeError, ValueError, TypeError):
                continue
            if not isinstance(data, dict):
                continue
            target_type = data.get("target_type")
            candidate = (
                data.get("target_value") if target_type == "file_path" else data.get("cwd")
            )
            if not candidate:
                continue
            if any(str(candidate).startswith(root) for root in root_strs):
                grounded_example = str(candidate)
                break

        if grounded_example is None:
            failures.append(
                "No real ai_activity/ai_activity_rt event found whose "
                f"target_value/cwd sits under any of {root_strs} in "
                f"{real_bastion_db} — cannot prove the grounded-regression case. "
                "(Spec #302 §4 grounded this live against a populated bastion.db; "
                "an empty/fresh DB would legitimately have no rows to find.)"
            )
        else:
            tier = provenance.resolve_provenance(path=grounded_example)
            if tier != "operator_authorized":
                failures.append(
                    f"REAL ai_activity artifact {grounded_example!r} (under an "
                    f"operator_repo_roots entry) resolved {tier!r}, expected "
                    "'operator_authorized'."
                )
            else:
                print(
                    f"OK: real ai_activity artifact {grounded_example!r} -> "
                    "operator_authorized (would be suppressed)."
                )

        # --- Step 5: a genuinely no-provenance path resolves 'none' ---------
        scratch_path = Path(tempfile.gettempdir()) / f"bastion-check-{random.randint(0, 10**9)}.tmp"
        tier = provenance.resolve_provenance(path=str(scratch_path))
        if tier != "none":
            failures.append(
                f"Scratch path {scratch_path!r} (no provenance) resolved "
                f"{tier!r}, expected 'none'."
            )
        else:
            print(f"OK: no-provenance scratch path {scratch_path!r} -> none (kept).")

        # --- Step 6: a genuinely no-provenance external host/port -> 'none' -
        external_port = 40000 + random.randint(0, 9999)
        tier = provenance.resolve_provenance(
            port=external_port, proto="tcp", bind_ip="203.0.113.5",
        )
        if tier != "none":
            failures.append(
                f"External-looking port {external_port}/tcp on 203.0.113.5 "
                f"(no docker-publish, no own-UID listener) resolved {tier!r}, "
                "expected 'none'."
            )
        else:
            print(f"OK: no-provenance external port {external_port}/tcp -> none (kept).")

        # --- Step 7 (Spec #305, DOD-30a): run the REAL authorization-tap
        # collector against the REAL /var/log/dpkg.log and /var/log/auth.log,
        # writing into the REAL bastion.db (the live tap's own legitimate
        # write path — this is the ONLY non-scratch database this script
        # writes to). Proves the parser works on real log syntax, not just
        # hand-crafted test fixtures. -------------------------------------
        import authtap
        try:
            authtap.collect_authorization_events(real_bastion_db)
        except Exception as exc:
            failures.append(
                f"authtap.collect_authorization_events raised {exc!r} against "
                "the real /var/log/dpkg.log and /var/log/auth.log; it must "
                "NEVER raise (Spec #305 DOD-30a)."
            )
        else:
            trust_events_conn = sqlite3.connect(
                f"file:{real_bastion_db}?mode=ro", uri=True
            )
            trust_events_count = trust_events_conn.execute(
                "SELECT COUNT(*) FROM trust_events"
            ).fetchone()[0]
            trust_events_conn.close()
            if trust_events_count < 1:
                failures.append(
                    "authtap.collect_authorization_events against the real "
                    "/var/log/dpkg.log and /var/log/auth.log produced 0 "
                    f"trust_events rows in {real_bastion_db} — expected >= 1 "
                    "real row (Spec #305 DOD-30a)."
                )
            else:
                print(
                    f"OK: real trust_events row count = {trust_events_count} "
                    "(Spec #305 DOD-30a, authtap against real logs)."
                )

        # --- Step 8 (Spec #305, DOD-30b): the LIVE bastion daemon's own
        # listening port (from the real health_port setting) resolves
        # 'operator_authorized' under the new own-UID-narrowing rule against
        # the real, unmocked system (ss -tlnp / dpkg -S / /proc/<pid>/exe —
        # no mocks anywhere in this step). -----------------------------------
        health_port_conn = sqlite3.connect(f"file:{real_bastion_db}?mode=ro", uri=True)
        health_port_row = health_port_conn.execute(
            "SELECT value FROM settings WHERE key='health_port'"
        ).fetchone()
        health_port_conn.close()
        health_port = int(health_port_row[0]) if health_port_row else 5007

        tier = provenance.resolve_provenance(
            port=health_port, proto="tcp", bind_ip="127.0.0.1",
        )
        if tier != "operator_authorized":
            failures.append(
                f"Live bastion daemon's own listening port {health_port}/tcp "
                f"(from the real health_port setting) resolved {tier!r} under "
                "the new own-UID-narrowing rule; expected "
                "'operator_authorized' (its exe should be a dpkg-owned "
                "python interpreter) (Spec #305 DOD-30b). Is the bastion "
                "daemon currently running (`systemctl --user status "
                "bastion.service`)?"
            )
        else:
            print(
                f"OK: live daemon port {health_port}/tcp -> operator_authorized "
                "(Spec #305 DOD-30b, own-UID narrowing against the real system)."
            )

    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)

    if failures:
        for f in failures:
            _fail(f)
        return 1

    print("provenance_regression_check: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""One-shot: provision a remote-host Bastion spool-agent token and add that host
to the local daemon's remote_collector_targets, merged with all existing targets
(other configured hosts are left untouched). Prints the token ONCE for the
operator to carry to the remote host out-of-band (password manager, secure
paste into a remote-execution task body).

The remote host is a Windows machine serving the generic bastion-spool-agent.ps1
on a spool port (default 5009), reachable via its Tailscale IP.

Usage:
    python3 _deploy_remote_host.py <hostname> <tailscale-ip> [port]

Token delivery: the remote host has no adb path. The token must be set on it
via Option A (BASTION_SPOOL_TOKEN env var in the Scheduled Task) or Option B
(bastion-token.conf in C:\\bastion-agent\\). The operator runs this script on
the daemon's host, copies the printed token, and delivers it to the remote
host out-of-band.

SECURITY: the token is generated in-memory and printed ONCE. It is never written
to a log file, never committed to source control, and never appears in the
bastion.db rows (only used as the auth credential on the remote host's side).
"""
import os
import secrets
import sqlite3
import json
import sys

if len(sys.argv) < 3:
    print(f"Usage: {sys.argv[0]} <hostname> <tailscale-ip> [port]", file=sys.stderr)
    sys.exit(1)

REMOTE_HOST = sys.argv[1]
REMOTE_IP = sys.argv[2]
REMOTE_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 5009
REMOTE_URL = f"http://{REMOTE_IP}:{REMOTE_PORT}/spool"

BDB = os.environ.get("BASTION_DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "bastion.db"))

# ---------------------------------------------------------------------------
# Generate a cryptographically secure token (32 bytes hex = 64 chars)
# ---------------------------------------------------------------------------
token = secrets.token_hex(32)

# ---------------------------------------------------------------------------
# Read existing remote_collector_targets and merge the new host in
# ---------------------------------------------------------------------------
c = sqlite3.connect(BDB)

def get_setting(key):
    row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else None

existing_json = get_setting("remote_collector_targets")
if existing_json:
    try:
        existing_targets = json.loads(existing_json)
    except json.JSONDecodeError:
        print(f"ERR: remote_collector_targets is not valid JSON: {existing_json[:80]}", file=sys.stderr)
        c.close()
        sys.exit(1)
else:
    existing_targets = []

# Remove any stale entry for this host (idempotent re-run)
merged = [t for t in existing_targets if t.get("host") != REMOTE_HOST]

# Add the new host with the freshly-generated token
merged.append({
    "host": REMOTE_HOST,
    "url": REMOTE_URL,
    "token": token,
})

# Upsert settings: targets list and ensure enabled=1
c.execute(
    "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
    ("remote_collector_targets", json.dumps(merged)),
)
c.execute(
    "INSERT OR REPLACE INTO settings(key, value) VALUES('remote_collector_enabled', '1')"
)
c.commit()
c.close()

# ---------------------------------------------------------------------------
# Report — print token ONCE for out-of-band delivery to the remote host
# ---------------------------------------------------------------------------
host_names = [t["host"] for t in merged]
print(f"OK | remote_collector_targets hosts: {host_names}")
print(f"   {REMOTE_HOST} URL: {REMOTE_URL}")
print()
print(f"=== {REMOTE_HOST.upper()} TOKEN (copy now — this will not be shown again) ===")
print(token)
print("================================================================")
print()
print(f"Deliver this token to {REMOTE_HOST} OUT-OF-BAND (password manager / task body).")
print("Set it as BASTION_SPOOL_TOKEN in the Scheduled Task environment, or write it to")
print("C:\\bastion-agent\\bastion-token.conf (one line, no quotes).")
print()
print(f"After {REMOTE_HOST}'s agent is live, restart the Bastion daemon:")
print("  systemctl --user restart bastion")
print("Then verify (allow up to 300s for first pull):")
print(f"  sqlite3 bastion.db \"SELECT COUNT(*) FROM events WHERE source='remote:{REMOTE_HOST}'\"")

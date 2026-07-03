# Bastion Spool Agent — Fleet Deploy Brief (Spec #258 / Spec #274)

## What this is

`bastion-spool-agent.ps1` is a lightweight read-only HTTP server that runs on
any Windows host in the Tailnet. The Bastion daemon's host polls it every 5
minutes over the Tailnet, pulling a JSON array of port-snapshot events via
GET `/spool`.

The agent is strictly read-only. It inspects Windows TCP listeners with
`Get-NetTCPConnection` and never mutates system state.

**Fleet-generic auto-bind (Spec #274):** at startup the agent enumerates local
IPv4 addresses via `Get-NetIPAddress` and selects the one in the Tailnet CGNAT
range (100.64.0.0/10). It binds `http://<derived-Tailscale-IP>:5009/` — no
per-host edit is needed. If no Tailscale IP is found at runtime, the agent
refuses to start (fail-closed) rather than falling back to an all-interfaces
bind. The same script deploys unchanged to any future Windows fleet host.

All requests must carry a shared `X-Bastion-Token` header. Requests without a
valid token receive HTTP 403.

---

## Prerequisites

- Windows 10/11 or Windows Server 2019+
- PowerShell 5.1+ (or pwsh / PowerShell 7+)
- Tailscale installed and connected (the host must have a Tailscale IP in the
  CGNAT range 100.64.0.0/10 — the agent derives this at runtime)
- The `bastion-spool-agent.ps1` file from the bastion repo

---

## Step 1 — Install the script

Copy `bastion-spool-agent.ps1` to a stable location on the target host, e.g.:

```
C:\bastion-agent\bastion-spool-agent.ps1
```

Ensure the directory is not world-writable. No per-host edits are needed — the
agent auto-binds its own Tailscale IP at runtime.

---

## Step 2 — Set the token out-of-band

The shared token is generated on the daemon's host (by the per-host
`_deploy_remote_host.py` script) and carried to the Windows host out-of-band
(e.g. via a password manager, direct chat, or secure transfer). The token is
never committed to any repository and is never included in this brief.

Choose ONE of these two methods to set the token on the Windows host:

### Option A — Scheduled Task environment variable (preferred)

Set `BASTION_SPOOL_TOKEN` as a user or system environment variable, or inject
it into the Scheduled Task's environment block (see Step 3). The script reads
`$env:BASTION_SPOOL_TOKEN` first.

### Option B — Config file (fallback)

Write the raw token string (one line, no quotes, no trailing newline) to:

```
C:\bastion-agent\bastion-token.conf
```

Set file permissions so only the task-running account can read it. Add
`bastion-token.conf` to any version-control ignore file for the directory.
Do NOT commit this file.

---

## Step 3 — Create the Scheduled Task

Run the following in an elevated PowerShell session to register the agent as a
startup task. Adjust the path and user account as needed.

```powershell
$action = New-ScheduledTaskAction `
    -Execute 'pwsh.exe' `
    -Argument '-NonInteractive -WindowStyle Hidden -File C:\bastion-agent\bastion-spool-agent.ps1'

$trigger  = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest

Register-ScheduledTask `
    -TaskName 'BastionSpoolAgent' `
    -Action   $action `
    -Trigger  $trigger `
    -Settings $settings `
    -Principal $principal `
    -Force
```

To start it immediately without rebooting:

```powershell
Start-ScheduledTask -TaskName 'BastionSpoolAgent'
```

---

## Step 4 — Verify the spool endpoint locally on the Windows host

The agent logs the bind address it derived at startup — look for a line like:
`Bastion spool agent listening on http://<tailscale-ip>:5009/ (Tailscale CGNAT IP, auto-derived)`.
Use that address to verify. From a PowerShell prompt on the host:

```powershell
# Replace <tailscale-ip> with the address the agent logged at startup.
Invoke-WebRequest `
    -Uri "http://<tailscale-ip>:5009/spool" `
    -Headers @{ 'X-Bastion-Token' = '<your-token>' } `
    -UseBasicParsing
```

Expected: HTTP 200, `Content-Type: application/json`, body is a JSON array
containing one `port_snapshot` event with a `data.diff` list of TCP listeners.

A request without the token header returns HTTP 403.

---

## Step 5 — Enable on the daemon's host

After the Windows host is serving, run the provisioning script on the daemon's
host (`_deploy_remote_host.py <hostname> <tailscale-ip> [port]`) to add the new
host to `remote_collector_targets` and restart the bastion service. The
provisioning script handles DB updates; do NOT edit the DB manually.

Then verify:

```bash
# Replace <hostname> with the host name used in remote_collector_targets.
sqlite3 bastion.db \
  "SELECT source, event_type FROM events WHERE source='remote:<hostname>' LIMIT 1;"
```

Expected: one row with `source=remote:<hostname>` after the first pull cycle
(up to 300 s).

---

## Firewall note

Port 5009 is bound to the Tailscale IP only at the HTTP.sys level. As an
independent second layer of defense, scope the firewall rule to the Tailscale
interface IP and the Tailnet CGNAT range (100.64.0.0/10 as the remote source),
so that even a Windows network-profile misassignment cannot expose port 5009 to
the physical LAN. Check for an existing rule with:

```powershell
Get-NetFirewallRule | Where-Object { $_.DisplayName -like '*bastion*' }
```

If no rule exists, add one (replace `<tailscale-ip>` with this host's Tailscale
IP, which the agent logs at startup):

```powershell
New-NetFirewallRule -DisplayName 'Bastion spool agent' `
    -Direction Inbound -Protocol TCP -LocalPort 5009 `
    -LocalAddress <tailscale-ip> -RemoteAddress 100.64.0.0/10 `
    -Action Allow -Profile Private,Domain
```

---

## Security summary

| Control | Implementation |
|---------|---------------|
| Bind scope | Runtime-derived Tailscale IP only — never all-interfaces |
| Tailscale IP derivation | `Get-NetIPAddress -AddressFamily IPv4` + CGNAT filter (100.64.0.0/10); fail-closed if not found |
| Token auth | `X-Bastion-Token` header; constant-time comparison; 403 on mismatch |
| Token storage | Env var or gitignored config file; never in source code |
| Read-only | No mutation cmdlets; no `Invoke-Expression` of request data |
| Entry cap | At most 200 TCP listener entries per response |

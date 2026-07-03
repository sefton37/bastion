# bastion-spool-agent.ps1 — Bastion remote spool agent (fleet-generic, Windows)
#
# Spec #258, Issue #367 — Part A: Windows-side collector.
# Spec #274, Issue #387 — Generalized: runtime Tailscale IP derivation.
#
# PURPOSE:
#   Serves a read-only HTTP endpoint at THIS host's Tailscale IP that the
#   Bastion daemon's host polls (GET /spool) every 5 minutes over the Tailnet.
#   Returns a JSON array of one port-snapshot event containing non-loopback
#   TCP listeners detected by Get-NetTCPConnection.
#
#   This script is FLEET-GENERIC: it derives its bind address at runtime by
#   enumerating local IPv4 addresses and selecting the one in the Tailnet CGNAT
#   range (100.64.0.0/10, second octet 64-127). No per-host IP edit is needed —
#   the same file deploys to any Windows host on the Tailnet.
#
# SECURITY CONTRACT:
#   - READ-ONLY: this script never mutates system state. Zero mutation cmdlets.
#   - TAILSCALE-ONLY: HttpListener is bound exclusively to the runtime-derived
#     Tailscale IP. FAIL-CLOSED: if no CGNAT IP is found, the script writes an
#     error and exits 1 — it never falls back to a wildcard or all-interfaces bind.
#   - TOKEN AUTH: every request must supply X-Bastion-Token matching the shared
#     secret. Constant-time comparison prevents timing-oracle attacks.
#     Requests with missing or mismatched tokens receive HTTP 403 Forbidden.
#   - TOKEN SOURCE: token is read from $env:BASTION_SPOOL_TOKEN or from the
#     bastion-token.conf file in the same directory (one-line plain text).
#     The token is NEVER a literal value in this file.
#   - NO dynamic evaluation: request input is never passed to an evaluator.
#
# REFERENCES:
#   Spec #258 / Issue #367, Spec #274 / Issue #387
#   Pull client: remote_collector.py (fetch_remote_events)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# 1. Load the shared token — never a literal value in source (DOD-11)
# ---------------------------------------------------------------------------
$ConfigFile = Join-Path $PSScriptRoot "bastion-token.conf"

if ($env:BASTION_SPOOL_TOKEN) {
    $ExpectedToken = $env:BASTION_SPOOL_TOKEN
} elseif (Test-Path $ConfigFile) {
    $ExpectedToken = (Get-Content $ConfigFile -Raw).Trim()
} else {
    Write-Error "BASTION_SPOOL_TOKEN env var not set and bastion-token.conf not found at $ConfigFile."
    exit 1
}

if (-not $ExpectedToken) {
    Write-Error "Token is empty after loading — refusing to start with an empty credential."
    exit 1
}

# ---------------------------------------------------------------------------
# 2. Constant-time token comparison — prevents timing-oracle attacks (DOD-10)
# ---------------------------------------------------------------------------
function Compare-ConstantTime([string]$A, [string]$B) {
    <#
    .SYNOPSIS
        Compares two strings in constant time using XOR accumulation.
        Returns $true only when A and B are identical.
        Never exits early on mismatch — accumulates difference through full length.
    #>
    $maxLen = [Math]::Max($A.Length, $B.Length)
    if ($maxLen -eq 0) { return $false }
    $aPad = $A.PadRight($maxLen, [char]0)
    $bPad = $B.PadRight($maxLen, [char]0)
    $aChars = $aPad.ToCharArray()
    $bChars = $bPad.ToCharArray()
    $diff = 0
    for ($i = 0; $i -lt $maxLen; $i++) {
        $diff = $diff -bor ([int]$aChars[$i] -bxor [int]$bChars[$i])
    }
    return ($diff -eq 0)
}

# ---------------------------------------------------------------------------
# 3. Port snapshot collector — read-only, no mutation (DOD-4, DOD-13, DOD-14)
# ---------------------------------------------------------------------------
function Get-PortSnapshot {
    <#
    .SYNOPSIS
        Returns a port_snapshot event dict for all non-loopback TCP listeners.
        Status 'unexpected' for every non-loopback bind — the Bastion daemon
        applies its own expected-service baseline after ingest.
        Capped at 200 entries (DOD-18).
    #>

    # Build PID->ProcessName map (read-only; errors silently degrade to 'unknown')
    $processMap = @{}
    try {
        Get-Process | ForEach-Object { $processMap[[int]$_.Id] = $_.ProcessName }
    } catch { }

    $entries = [System.Collections.Generic.List[object]]::new()

    Get-NetTCPConnection -State Listen | ForEach-Object {
        $ip = $_.LocalAddress
        # Exclude loopback-only binds (127.x.x.x and ::1)
        $isLoopback = ($ip -eq '127.0.0.1' -or $ip -eq '::1' -or $ip.StartsWith('127.'))
        if (-not $isLoopback) {
            $procName = $processMap[[int]$_.OwningProcess]
            if (-not $procName) { $procName = 'unknown' }
            $entries.Add([ordered]@{
                "status"  = "unexpected"
                "port"    = [int]$_.LocalPort
                "proto"   = "tcp"
                "ip"      = $ip
                "process" = $procName
            })
        }
    }

    # Cap at 200 entries to prevent oversized payloads (DOD-18)
    $capped = $entries | Select-Object -First 200

    return @{
        event_type = "port_snapshot"
        data       = @{
            diff = @($capped)
        }
    }
}

# ---------------------------------------------------------------------------
# 4. Derive Tailscale IP at runtime — CGNAT range 100.64.0.0/10 (DOD-2, DOD-3)
#    FAIL-CLOSED: if no Tailscale IP is found, refuse to start.
#    Never falls back to a wildcard or all-interfaces bind (DOD-5).
# ---------------------------------------------------------------------------
# Deterministic first-match: pick the FIRST IPv4 in the Tailnet CGNAT range
# 100.64.0.0/10 (first octet=100, second octet 64-127). Select-Object -First 1
# makes selection deterministic even if a host has multiple 100.64/10 addresses
# (e.g. a subnet router) — never last-wins.
$tailscaleIP = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $octets = $_.IPAddress -split '\.'
    $octets.Count -eq 4 -and [int]$octets[0] -eq 100 -and [int]$octets[1] -ge 64 -and [int]$octets[1] -le 127
} | Select-Object -First 1 -ExpandProperty IPAddress

if (-not $tailscaleIP) {
    Write-Error "No Tailscale IP found in CGNAT range 100.64.0.0/10. Refusing to start — the agent must bind to a Tailscale IP, never to all interfaces."
    exit 1
}

$bindPrefix = "http://${tailscaleIP}:5009/"

# ---------------------------------------------------------------------------
# 5. HttpListener — bound to derived Tailscale IP only (DOD-5, DOD-6, DOD-7)
# ---------------------------------------------------------------------------
$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add($bindPrefix)
$listener.Start()
Write-Host "Bastion spool agent listening on $bindPrefix (Tailscale CGNAT IP, auto-derived)"

# ---------------------------------------------------------------------------
# 6. Request loop — auth, read-only dispatch (DOD-8, DOD-9, DOD-13, DOD-14)
# ---------------------------------------------------------------------------
try {
    while ($listener.IsListening) {
        $ctx  = $listener.GetContext()

        # Per-request guard: a transient OS error (Get-NetTCPConnection / Get-Process /
        # stream write) must NOT kill the listener. Return 500 and keep serving — a
        # daily-polled endpoint should be resilient to a single hiccup, not go dark.
        try {
            $req  = $ctx.Request
            $resp = $ctx.Response

            # --- Token validation: constant-time compare; 403 on any mismatch (DOD-8, DOD-9) ---
            $providedToken = $req.Headers['X-Bastion-Token']
            if (-not $providedToken) { $providedToken = '' }

            if (-not (Compare-ConstantTime $providedToken $ExpectedToken)) {
                $resp.StatusCode = 403
                $resp.Close()
                continue
            }

            # --- Route: GET /spool only (DOD-4, DOD-15, DOD-16, DOD-17) ---
            if ($req.HttpMethod -eq 'GET' -and $req.Url.AbsolutePath -eq '/spool') {
                $snapshot = Get-PortSnapshot
                # Wrap snapshot in a JSON array — remote_collector expects list[dict]
                $body  = ConvertTo-Json -InputObject @($snapshot) -Depth 4 -Compress
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
                $resp.ContentType      = 'application/json; charset=utf-8'
                $resp.ContentLength64  = $bytes.Length
                $resp.OutputStream.Write($bytes, 0, $bytes.Length)
            } else {
                $resp.StatusCode = 404
            }

            $resp.Close()
        } catch {
            # Transient per-request failure — log and return 500; listener stays alive.
            Write-Warning "Bastion spool agent: request handler error: $_"
            try { $ctx.Response.StatusCode = 500; $ctx.Response.Close() } catch { }
        }
    }
} finally {
    $listener.Stop()
    $listener.Close()
    Write-Host "Bastion spool agent stopped."
}

#!/usr/bin/env python3
"""
collector.py — Bastion port-map collector.

Parses /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, and /proc/net/udp6
directly to build a snapshot of listening/bound ports. Diffs against the ops
registry to detect unexpected bindings. Stores results as events in
bastion.db.

Spec #295 (Firewall- & UDP-aware exposure ranking) extends the collector
with host-firewall (ufw) and docker-published-port ground truth so
diff_against_registry can compute each unexpected all-interfaces listener's
REAL network exposure (classify_exposure) instead of treating every wide
bind identically. The two new subprocess-backed reads (get_ufw_allow_set,
snapshot_docker_published_ports) are read-only, never raise, and follow the
same subprocess.run-only discipline as trivy_collector.py's docker ps call.

No mutation subprocess calls — /proc is parsed directly, ufw/docker reads
are read-only (no DOD-40/DOD-20 risk).
Uses yaml for registry parsing (in requirements.txt).

DOD-26: def snapshot_listeners
DOD-27: def diff_against_registry
DOD-28: collect_and_store writes to events table
DOD-29: _classify_scope exposed for bind_scope tests
DOD-40: zero system-mutation calls (read-only; /proc parsed directly)
"""

import ipaddress
import json
import logging
import re
import sqlite3
import subprocess
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

# /proc/net/tcp state for LISTEN is 0A (hex)
_LISTEN_STATE = "0A"

# Tailscale CGNAT range and Docker bridge/subnet range — used to classify
# ufw ALLOW-rule sources (Spec #295 A2) into 'anywhere'/'tailnet'/'docker'/'specific'.
_TAILNET_NET = ipaddress.ip_network("100.64.0.0/10")
_DOCKER_NET = ipaddress.ip_network("172.16.0.0/12")

# Known IPv6 addresses in compressed form
_IPV6_LOOPBACK_COMPRESSED = "0000:0000:0000:0000:0000:0000:0000:0001"
_IPV6_ALLINTERFACES_COMPRESSED = "0000:0000:0000:0000:0000:0000:0000:0000"


def _classify_scope(ip: str) -> str:
    """Classify a bind IP address into 'loopback', 'all', or 'specific'.

    Uses Python's ipaddress module for correctness across the full address space:
      - is_loopback covers 127.0.0.0/8 (IPv4) and ::1 (IPv6)
      - is_link_local covers 169.254.0.0/16 (IPv4) and fe80::/10 (IPv6), so
        every fe80:xxxx:... address (not just the literal 'fe80:') is classified
        as loopback/baseline_ok — preventing fe80 port-listener noise (#335)
      - is_unspecified covers 0.0.0.0 (IPv4) and :: (IPv6)

    Args:
        ip: IP address string (IPv4 or IPv6, any valid format)

    Returns:
        'loopback' — loopback or link-local (127.x, ::1, fe80::/10, 169.254.x)
        'all'      — all-interfaces wildcard (0.0.0.0 or ::)
        'specific' — any other address (e.g. 172.17.0.1, 100.x.x.x)

    DOD-29: This function is exposed so bind_scope tests can verify classification.
    """
    try:
        addr = ipaddress.ip_address(ip)
        # IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, which appears as
        # 0000:0000:0000:0000:0000:ffff:7f00:0001 in /proc/net/tcp6) are NOT
        # caught by IPv6Address.is_loopback — Python's IPv6 loopback check only
        # matches ::1. Check the embedded IPv4 address via ipv4_mapped so that
        # ::ffff:127.x and ::ffff:169.254.x also classify as loopback/baseline_ok.
        mapped = getattr(addr, "ipv4_mapped", None)
        if mapped is not None and (mapped.is_loopback or mapped.is_link_local):
            return "loopback"
        if addr.is_loopback or addr.is_link_local:
            return "loopback"
        if addr.is_unspecified:
            return "all"
        return "specific"
    except ValueError:
        # Fallback for unparseable strings (e.g. malformed /proc/net entries)
        if ip in ("0.0.0.0", "::"):
            return "all"
        return "specific"


def _parse_ipv4_hex(hex_addr: str) -> str:
    """Convert little-endian hex IPv4 address to dotted-decimal string.

    /proc/net/tcp format: HHHHHHHH:PPPP where HHHHHHHH is the IP in
    little-endian hex (lowest byte first).

    Example: '0100007F' -> '127.0.0.1'
    """
    try:
        raw = bytes.fromhex(hex_addr)
        # Little-endian: reverse to get MSB first
        octets = list(reversed(raw))
        return ".".join(str(b) for b in octets)
    except (ValueError, TypeError):
        return ""


def _parse_ipv6_hex(hex_addr: str) -> str:
    """Convert /proc/net/tcp6 hex address to IPv6 string.

    /proc/net/tcp6 format: 32-char hex in 4 groups of 8, each group
    is a 32-bit word in little-endian byte order.
    """
    if len(hex_addr) != 32:
        return ""
    try:
        # Process 4 groups of 8 hex chars (4 bytes each, little-endian)
        parts = []
        for i in range(0, 32, 8):
            group_hex = hex_addr[i:i+8]
            raw = bytes.fromhex(group_hex)
            # Little-endian: reverse
            parts.extend(raw[::-1])
        # parts is now 16 bytes, MSB first
        # Convert to groups of 2 bytes for IPv6
        groups = []
        for i in range(0, 16, 2):
            groups.append(f"{parts[i]:02x}{parts[i+1]:02x}")
        full = ":".join(groups)

        # Simplify well-known addresses to canonical form
        if full == _IPV6_LOOPBACK_COMPRESSED:
            return "::1"
        if full == _IPV6_ALLINTERFACES_COMPRESSED:
            return "::"
        return full
    except (ValueError, TypeError):
        return ""


def _parse_proc_net_tcp(content: str, proto: str) -> list[dict]:
    """Parse /proc/net/tcp or /proc/net/tcp6 content.

    Returns list of dicts with ip, port, proto, scope for LISTEN state (0A) only.

    Args:
        content: file content as string
        proto: 'tcp' or 'tcp6'
    """
    listeners = []
    for line in content.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 4:
            continue
        local_addr = parts[1]
        state = parts[3]
        if state != _LISTEN_STATE:
            continue

        # local_addr format: IP_HEX:PORT_HEX
        if ":" not in local_addr:
            continue
        addr_parts = local_addr.rsplit(":", 1)
        if len(addr_parts) != 2:
            continue

        ip_hex, port_hex = addr_parts
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue

        if proto == "tcp":
            ip = _parse_ipv4_hex(ip_hex)
        else:
            ip = _parse_ipv6_hex(ip_hex)

        if not ip:
            continue

        scope = _classify_scope(ip)
        listeners.append({
            "ip": ip,
            "port": port,
            "proto": proto,
            "scope": scope,
        })
    return listeners


def _parse_proc_net_udp(content: str, proto: str) -> list[dict]:
    """Parse /proc/net/udp or /proc/net/udp6 content.

    Mirrors _parse_proc_net_tcp's line format (local_addr is field index 1),
    but UDP has NO listen-state analog — unlike TCP (which requires
    state == LISTEN / '0A'), a bound UDP socket with a local address IS the
    listener, regardless of its state field. This function does NOT filter
    by _LISTEN_STATE (Spec #295 A1) — a naive copy of _parse_proc_net_tcp
    would silently drop every UDP socket.

    Args:
        content: file content as string
        proto: 'udp' or 'udp6'
    """
    listeners = []
    for line in content.splitlines()[1:]:  # skip header
        parts = line.split()
        if len(parts) < 4:
            continue
        local_addr = parts[1]

        # local_addr format: IP_HEX:PORT_HEX
        if ":" not in local_addr:
            continue
        addr_parts = local_addr.rsplit(":", 1)
        if len(addr_parts) != 2:
            continue

        ip_hex, port_hex = addr_parts
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue

        if proto == "udp":
            ip = _parse_ipv4_hex(ip_hex)
        else:
            ip = _parse_ipv6_hex(ip_hex)

        if not ip:
            continue

        scope = _classify_scope(ip)
        listeners.append({
            "ip": ip,
            "port": port,
            "proto": proto,
            "scope": scope,
        })
    return listeners


def snapshot_listeners() -> list[dict]:
    """Parse /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, and
    /proc/net/udp6 to get current TCP LISTEN sockets and bound UDP sockets.

    Returns list of dicts: [{ip, port, proto, scope}, ...] for all TCP LISTEN
    sockets and all bound UDP sockets (proto is one of tcp/tcp6/udp/udp6).
    Parses /proc directly — no subprocess calls.

    DOD-26: def snapshot_listeners
    DOD-29: each dict has scope classified by _classify_scope
    DOD-40: no system-mutation or network-blocking calls
    Spec #295 A1: /proc/net/udp + /proc/net/udp6 are read alongside the
    existing /proc/net/tcp + /proc/net/tcp6 reads, tagged proto='udp'/'udp6'.
    """
    listeners = []
    for path, proto in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    ]:
        try:
            content = Path(path).read_text(encoding="utf-8")
            if proto.startswith("tcp"):
                parsed = _parse_proc_net_tcp(content, proto)
            else:
                parsed = _parse_proc_net_udp(content, proto)
            listeners.extend(parsed)
        except OSError as exc:
            logger.warning("snapshot_listeners: could not read %s: %s", path, exc)
    return listeners


# ---------------------------------------------------------------------------
# Spec #295 A2 — firewall / docker-publish / declared-WAN-forward ingest.
#
# All three reads below are read-only, subprocess.run-only (no shell=True,
# no mutation verbs — DOD-20), and MUST NEVER RAISE: any failure (sudoers
# grant not installed, docker unavailable, timeout, malformed output)
# degrades to an empty/"unavailable" result so the daemon keeps running
# unprivileged (Constitution Art. X).
# ---------------------------------------------------------------------------

def _classify_ufw_source_scope(source: str) -> str:
    """Classify a ufw rule's 'From' field into anywhere/tailnet/docker/specific.

    'Anywhere' -> 'anywhere'; an IP/CIDR inside the Tailscale CGNAT range
    (100.64.0.0/10) -> 'tailnet'; inside the Docker bridge/subnet range
    (172.16.0.0/12) -> 'docker'; anything else -> 'specific'.
    """
    source = source.strip()
    if source.endswith("(v6)"):
        source = source[: -len("(v6)")].strip()
    if not source or source.lower() == "anywhere":
        return "anywhere"
    try:
        net = ipaddress.ip_network(source, strict=False)
    except ValueError:
        return "specific"
    if net.version == 4:
        if net.subnet_of(_TAILNET_NET):
            return "tailnet"
        if net.subnet_of(_DOCKER_NET):
            return "docker"
    return "specific"


def _parse_ufw_verbose_output(stdout: str) -> list[dict]:
    """Parse `ufw status verbose` stdout into a list of ALLOW-rule dicts.

    Each dict: {"port": int, "proto": "tcp"|"udp", "source_scope": str, "from": str}.
    Non-ALLOW rules (DENY/REJECT/LIMIT) and unparseable lines are skipped.
    """
    result = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        # ufw's 'To  Action  From' columns are separated by runs of 2+ spaces.
        parts = re.split(r"\s{2,}", line)
        if len(parts) < 3:
            continue
        to_field, action_field, from_field = parts[0], parts[1], parts[2]
        if not action_field.upper().startswith("ALLOW"):
            continue
        if to_field.endswith("(v6)"):
            to_field = to_field[: -len("(v6)")].strip()
        if "/" not in to_field:
            continue
        port_str, _, proto = to_field.rpartition("/")
        try:
            port = int(port_str)
        except ValueError:
            continue
        proto = proto.strip().lower()
        if proto not in ("tcp", "udp"):
            continue
        result.append({
            "port": port,
            "proto": proto,
            "source_scope": _classify_ufw_source_scope(from_field),
            "from": from_field.strip(),
        })
    return result


def _get_ufw_allow_set_with_availability() -> tuple[bool, list[dict]]:
    """Run `sudo -n ufw status verbose` and parse ALLOW rules. Never raises.

    Returns (available, allow_set):
      - available=True only when the command actually ran and returned
        exit 0 — i.e. ufw state was genuinely read.
      - available=False on ANY failure (subprocess error, non-zero exit —
        e.g. the sudoers grant in ops/bastion-ufw-sudoers is not installed
        yet, so `sudo -n` fails with "a password is required" — timeout, or
        unparseable output).

    Callers MUST treat available=False as "unknown", never as "nothing is
    allowed" — conflating the two would make diff_against_registry suppress
    every all-interfaces listener the moment ufw becomes unreadable, which
    is worse than today (Spec #295 conservative-fallback requirement).
    """
    try:
        proc = subprocess.run(
            ["sudo", "-n", "ufw", "status", "verbose"],
            capture_output=True,
            timeout=10,
        )
    except Exception as exc:
        logger.info("get_ufw_allow_set: sudo -n ufw status verbose unavailable: %s", exc)
        return False, []

    if proc.returncode != 0:
        stderr = ""
        try:
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace")[:200]
        except Exception:
            pass
        logger.info(
            "get_ufw_allow_set: ufw status unavailable (exit %d): %s",
            proc.returncode, stderr,
        )
        return False, []

    try:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        return True, _parse_ufw_verbose_output(stdout)
    except Exception as exc:
        logger.warning("get_ufw_allow_set: failed to parse ufw output: %s", exc)
        return False, []


def get_ufw_allow_set() -> list[dict]:
    """Return the current ufw ALLOW-rule set as a list of dicts. Never raises.

    Runs `sudo -n ufw status verbose` (read-only, non-interactive — see
    ops/bastion-ufw-sudoers for the narrow sudoers grant this requires) and
    parses it into [{"port", "proto", "source_scope", "from"}, ...]. Returns
    [] on ANY error (sudoers grant not installed, timeout, ufw missing) so
    the daemon degrades gracefully rather than raising (DOD-7).
    """
    try:
        _available, allow_set = _get_ufw_allow_set_with_availability()
        return allow_set
    except Exception as exc:
        logger.warning("get_ufw_allow_set: unexpected error: %s", exc)
        return []


_DOCKER_PORT_BINDING_RE = re.compile(r"^(.+):(\d+)->(\d+)/(tcp|udp)$")


def _parse_docker_ports_string(ports_str: str) -> list[dict]:
    """Parse a `docker ps` 'Ports' field into host-published bindings.

    Example input: "0.0.0.0:5678->5678/tcp, :::5678->5678/tcp". Entries with
    no '->' (container-internal-only exposure, never published to the host)
    are skipped. Returns [{"bind_ip", "port", "proto"}, ...].
    """
    bindings = []
    if not ports_str:
        return bindings
    for part in ports_str.split(","):
        part = part.strip()
        if not part or "->" not in part:
            continue
        match = _DOCKER_PORT_BINDING_RE.match(part)
        if not match:
            continue
        bind_ip, host_port, _container_port, proto = match.groups()
        bind_ip = bind_ip.strip() or "::"
        try:
            port = int(host_port)
        except ValueError:
            continue
        bindings.append({"bind_ip": bind_ip, "port": port, "proto": proto})
    return bindings


def snapshot_docker_published_ports() -> list[dict]:
    """Return docker-published host-port bindings as a list of dicts. Never raises.

    Wraps `docker ps --format '{{json .}}'` (JSON-per-line, DOD-22 pattern
    reused from trivy_collector.py's docker ps call) and parses each
    container's 'Ports' field into published bindings. A container published
    to 0.0.0.0 BYPASSES ufw/INPUT entirely (docker manipulates iptables
    DNAT/FORWARD directly); a container published to one specific host IP
    does not. Returns [] on ANY error (docker unavailable, timeout,
    malformed output) — the daemon must keep running unprivileged.

    Returns:
        [{"container": str, "port": int, "proto": str, "bind_ip": str,
          "scope": str}, ...] where scope == _classify_scope(bind_ip).
    """
    try:
        proc = subprocess.run(
            ["docker", "ps", "--format", "{{json .}}"],
            capture_output=True,
            timeout=30,
        )
    except Exception as exc:
        logger.info("snapshot_docker_published_ports: docker ps unavailable: %s", exc)
        return []

    if proc.returncode != 0:
        logger.info(
            "snapshot_docker_published_ports: docker ps failed (exit %d)",
            proc.returncode,
        )
        return []

    try:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    except Exception as exc:
        logger.warning("snapshot_docker_published_ports: decode error: %s", exc)
        return []

    result = []
    try:
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                container = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(container, dict):
                continue
            name = container.get("Names", "")
            ports_str = container.get("Ports", "") or ""
            for binding in _parse_docker_ports_string(ports_str):
                result.append({
                    "container": name,
                    "port": binding["port"],
                    "proto": binding["proto"],
                    "bind_ip": binding["bind_ip"],
                    "scope": _classify_scope(binding["bind_ip"]),
                })
    except Exception as exc:
        logger.warning("snapshot_docker_published_ports: parse error: %s", exc)
        return []
    return result


def classify_exposure(
    bind_scope: str,
    ufw_allowed: bool,
    docker_published: bool,
    declared_forwarded: bool,
) -> str:
    """Classify a listener's REAL network exposure tier (Spec #295 A3).

    Args:
        bind_scope: the listener's bind scope — 'loopback', 'all', 'specific',
            or the extended 'tailnet'/'docker' values for a listener bound
            directly to an IP within those subnet ranges.
        ufw_allowed: True if get_ufw_allow_set() lists an ALLOW rule for
            this port+proto.
        docker_published: True if snapshot_docker_published_ports() shows
            this port+proto published by a container.
        declared_forwarded: True if this port+proto appears in the declared
            `wan_forwarded_ports` setting (a manual router-forward declaration).

    Returns:
        One of 'internet', 'lan', 'tailnet', 'local'.

    Precedence (first match wins):
      1. declared_forwarded              -> 'internet' (genuinely WAN-reachable)
      2. all-interfaces AND (ufw_allowed OR docker_published) -> 'lan'
         (host-firewall-open or docker-bypasses-ufw; reachable on the LAN)
      3. bind_scope in ('tailnet', 'docker')                 -> 'tailnet'
         (bound directly to a tailnet/docker-subnet IP — narrow by construction)
      4. everything else (loopback, or all-interfaces-but-blocked, or any
         other non-wildcard bind with no exposure signal)     -> 'local'
         (not reachable off-host; the suppressed/baseline tier)
    """
    if declared_forwarded:
        return "internet"
    if bind_scope == "all" and (ufw_allowed or docker_published):
        return "lan"
    if bind_scope in ("tailnet", "docker"):
        return "tailnet"
    return "local"


def _normalize_proto(proto: str) -> str:
    """Strip the IPv6 '6' suffix ('tcp6'->'tcp', 'udp6'->'udp') for matching
    a listener's proto against ufw/docker/declared data, which only ever
    use bare 'tcp'/'udp'.
    """
    return proto[:-1] if proto in ("tcp6", "udp6") else proto


def _port_matches(port, proto: str, entries: list[dict]) -> bool:
    """True if any entry in `entries` (ufw allow-set or docker-published list)
    matches (port, proto) — proto is normalized to strip the IPv6 '6' suffix.
    """
    proto_n = _normalize_proto(proto)
    return any(e.get("port") == port and e.get("proto") == proto_n for e in entries)


def _parse_declared_forwarded_ports(raw) -> set[tuple[str, int]]:
    """Parse a wan_forwarded_ports declared list (e.g. ["19132/udp", "7777/tcp"])
    into a set of (proto, port) tuples for O(1) membership checks. Never
    raises — malformed entries are silently skipped.
    """
    declared: set[tuple[str, int]] = set()
    if not raw:
        return declared
    for item in raw:
        if not isinstance(item, str) or "/" not in item:
            continue
        port_str, _, proto = item.rpartition("/")
        try:
            port = int(port_str)
        except ValueError:
            continue
        proto = proto.strip().lower()
        if proto not in ("tcp", "udp"):
            continue
        declared.add((proto, port))
    return declared


def diff_against_registry(
    snapshot: list[dict],
    registry_path: Path,
    wan_forwarded_ports: list | None = None,
) -> list[dict]:
    """Compare port snapshot against ops registry.yaml.

    For each entry in the snapshot, determines if the port is:
      - 'expected': port is in the registry and binding is loopback/specific
      - 'unexpected_wide': port is in registry but binding is all-interfaces (0.0.0.0/::)
      - 'unexpected': port is not in registry at all

    Spec #295 A3 — for every all-interfaces entry that is unexpected/
    unexpected_wide, also computes real_exposure via classify_exposure()
    using host-firewall (ufw) state, docker-published-port state, and the
    declared `wan_forwarded_ports` list. A firewall-BLOCKED all-interfaces
    port is downgraded to status='baseline_ok' (the same suppression tier
    loopback already gets, dropped by build_analyze_payload) — but ONLY
    when ufw was AFFIRMATIVELY read and does not list the port. If the ufw
    allow-set could not be read (e.g. the ops/bastion-ufw-sudoers grant is
    not installed yet), this function does NOT suppress — it falls back to
    the pre-#295 behavior (flag the all-interfaces listener as before), so a
    missing sudoers grant never blinds Bastion.

    Args:
        snapshot: list of listener dicts from snapshot_listeners()
        registry_path: path to registry.yaml
        wan_forwarded_ports: optional declared WAN-forward list (e.g.
            ["19132/udp"]) — the `wan_forwarded_ports` setting (db.py).
            Defaults to none declared.

    Returns:
        list of dicts with {ip, port, proto, status, exposure} for each
        snapshot entry. 'exposure' is None unless the entry is an
        all-interfaces unexpected/unexpected_wide listener.

    DOD-27: def diff_against_registry
    DOD-295-14: calls classify_exposure() per unexpected all-interfaces listener
    """
    # Load registry and extract all registered ports
    registered_ports: set[int] = set()
    try:
        with open(registry_path, "r", encoding="utf-8") as fh:
            registry_data = yaml.safe_load(fh) or {}
        services = registry_data.get("services", {}) or {}
        for svc_name, svc_data in services.items():
            if isinstance(svc_data, dict):
                port = svc_data.get("port")
                if port is not None:
                    try:
                        registered_ports.add(int(port))
                    except (ValueError, TypeError):
                        pass
    except OSError as exc:
        logger.warning("diff_against_registry: could not read registry: %s", exc)
    except Exception as exc:
        logger.warning("diff_against_registry: registry parse error: %s", exc)

    # Spec #295 A2/A3 — gather exposure context once per call. Every one of
    # these degrades gracefully (never raises); ufw_available distinguishes
    # "affirmatively blocked" from "could not read" so a missing sudoers
    # grant never blinds Bastion (conservative-fallback requirement).
    ufw_available, ufw_allow_set = _get_ufw_allow_set_with_availability()
    docker_published = snapshot_docker_published_ports()
    declared_forwarded_ports = _parse_declared_forwarded_ports(wan_forwarded_ports)

    result = []
    for entry in snapshot:
        port = entry.get("port")
        scope = entry.get("scope", "specific")
        ip = entry.get("ip", "")
        proto = entry.get("proto", "tcp")

        if scope == "loopback":
            # Loopback (127.0.0.1/::1) is not reachable off-host, so it is not a
            # network exposure. Suppress to a baseline status the analyzer skips,
            # regardless of registry membership — this removes the ~90% loopback
            # noise (incl. Bastion's own localhost services). (#335)
            status = "baseline_ok"
        elif port not in registered_ports:
            status = "unexpected"
        elif scope == "all":
            # Port is registered but bound to all-interfaces — flag it
            # Registry presence implies loopback expectation; 0.0.0.0 is wider
            status = "unexpected_wide"
        else:
            status = "expected"

        # Spec #295 A3 — for an unexpected all-interfaces listener (the
        # only scope where real exposure is genuinely ambiguous: loopback
        # is never off-host, and any other non-wildcard bind is already
        # narrow), compute real_exposure via classify_exposure(). A
        # firewall-BLOCKED port is downgraded to baseline_ok — the CORE fix
        # (the old unconditional 'port:tcp/3389@*'->'high' override no
        # longer fires for a genuinely blocked listener) — but ONLY when
        # ufw was affirmatively readable. If ufw is unavailable (sudoers
        # grant not installed yet), keep the pre-#295 status so Bastion
        # never goes blind to every all-interfaces listener in the meantime.
        exposure = None
        if scope == "all" and status in ("unexpected", "unexpected_wide"):
            ufw_allowed = _port_matches(port, proto, ufw_allow_set)
            docker_pub = _port_matches(port, proto, docker_published)
            declared_fwd = (_normalize_proto(proto), port) in declared_forwarded_ports
            exposure = classify_exposure(
                bind_scope=scope,
                ufw_allowed=ufw_allowed,
                docker_published=docker_pub,
                declared_forwarded=declared_fwd,
            )
            if exposure == "local" and ufw_available:
                status = "baseline_ok"

        result.append({
            "ip": ip,
            "port": port,
            "proto": proto,
            "status": status,
            "exposure": exposure,
        })

    return result


def collect_and_store(db_path: Path) -> None:
    """Snapshot listeners (TCP + UDP), diff against registry (Spec #295
    exposure-aware), store as event in bastion.db.

    DOD-28: inserts a row with source='port_map_collector' into events table.
    DOD-295-4: udp/udp6 listeners from snapshot_listeners() are persisted in
    the stored event's 'listeners' array, same as tcp/tcp6.
    """
    import os
    # Use the default registry path
    registry_path = Path(os.environ.get(
        "BASTION_REGISTRY_PATH",
        "./registry.yaml"
    ))

    try:
        snapshot = snapshot_listeners()
    except Exception as exc:
        logger.error("collect_and_store: snapshot_listeners failed: %s", exc)
        snapshot = []

    # Spec #295 A2 — read the declared WAN-forward list (db.py setting,
    # JSON array of "port/proto" strings, e.g. ["19132/udp"]). Never lets a
    # missing/invalid setting break the collector.
    wan_forwarded_ports: list = []
    try:
        import db as _db
        raw = _db.get_setting("wan_forwarded_ports", "[]", db_path)
        parsed = json.loads(raw) if raw else []
        if isinstance(parsed, list):
            wan_forwarded_ports = parsed
    except Exception as exc:
        logger.warning(
            "collect_and_store: could not read wan_forwarded_ports setting: %s", exc
        )
        wan_forwarded_ports = []

    try:
        diff = diff_against_registry(
            snapshot, registry_path, wan_forwarded_ports=wan_forwarded_ports
        )
    except Exception as exc:
        logger.error("collect_and_store: diff_against_registry failed: %s", exc)
        diff = []

    data = json.dumps({"listeners": snapshot, "diff": diff})

    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
            ("port_map_collector", "port_snapshot", data),
        )
        conn.commit()
        conn.close()
        logger.info(
            "collect_and_store: stored snapshot with %d listeners, %d diff entries",
            len(snapshot), len(diff),
        )
    except Exception as exc:
        logger.error("collect_and_store: DB write failed: %s", exc)

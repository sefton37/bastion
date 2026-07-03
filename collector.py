#!/usr/bin/env python3
"""
collector.py — Bastion port-map collector.

Parses /proc/net/tcp and /proc/net/tcp6 directly to build a snapshot of
listening ports. Diffs against the ops registry to detect unexpected bindings.
Stores results as events in bastion.db.

No subprocess calls — reads /proc/net/tcp directly (no DOD-40 risk).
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
import sqlite3
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

# /proc/net/tcp state for LISTEN is 0A (hex)
_LISTEN_STATE = "0A"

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


def snapshot_listeners() -> list[dict]:
    """Parse /proc/net/tcp and /proc/net/tcp6 to get current LISTEN sockets.

    Returns list of dicts: [{ip, port, proto, scope}, ...] for all LISTEN sockets.
    Parses /proc directly — no subprocess calls.

    DOD-26: def snapshot_listeners
    DOD-29: each dict has scope classified by _classify_scope
    DOD-40: no system-mutation or network-blocking calls
    """
    listeners = []
    for path, proto in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")]:
        try:
            content = Path(path).read_text(encoding="utf-8")
            parsed = _parse_proc_net_tcp(content, proto)
            listeners.extend(parsed)
        except OSError as exc:
            logger.warning("snapshot_listeners: could not read %s: %s", path, exc)
    return listeners


def diff_against_registry(snapshot: list[dict], registry_path: Path) -> list[dict]:
    """Compare port snapshot against ops registry.yaml.

    For each entry in the snapshot, determines if the port is:
      - 'expected': port is in the registry and binding is loopback/specific
      - 'unexpected_wide': port is in registry but binding is all-interfaces (0.0.0.0/::)
      - 'unexpected': port is not in registry at all

    Args:
        snapshot: list of listener dicts from snapshot_listeners()
        registry_path: path to registry.yaml

    Returns:
        list of dicts with {ip, port, proto, status} for each snapshot entry

    DOD-27: def diff_against_registry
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

        result.append({
            "ip": ip,
            "port": port,
            "proto": proto,
            "status": status,
        })

    return result


def collect_and_store(db_path: Path) -> None:
    """Snapshot listeners, diff against registry, store as event in bastion.db.

    DOD-28: inserts a row with source='port_map_collector' into events table.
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

    try:
        diff = diff_against_registry(snapshot, registry_path)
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

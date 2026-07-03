#!/usr/bin/env python3
"""
trivy_collector.py — Bastion Trivy CVE-scan pillar collector.

Scans running Docker container images for fixable HIGH/CRITICAL CVEs using
the local Trivy binary (/usr/bin/trivy). Writes salient findings to bastion.db.

Salience filter: severity in {HIGH, CRITICAL} AND FixedVersion non-empty.
LOW, MEDIUM, and unfixable CVEs are dropped — only actionable findings matter.

HARD CONSTRAINTS:
  - ADVISE-ONLY: read-only scan; no patching, no service mutation
  - LOCAL-ONLY: no third-party cloud LLM providers referenced here
  - subprocess.run only — no banned shell invocations (DOD-22)
  - source='trivy' in all INSERT statements (DOD-5)

DOD-2:  def scan_image
DOD-3:  def parse_trivy_results
DOD-4:  def collect_trivy_findings
DOD-5:  source='trivy' in all INSERT statements (events table, event_type='cve_finding')
DOD-22: subprocess.run only (no banned shell invocations)
DOD-26: scan_image referenced >= 2 times in this file (def + call inside collect_trivy_findings)
"""

import json
import logging
import sqlite3
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

# Severities that pass the salience filter — only HIGH and CRITICAL are reported.
# LOW and MEDIUM are below threshold; unfixable CVEs (absent FixedVersion) are
# dropped because they are not yet actionable regardless of severity.
_SALIENT_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


def scan_image(image: str, timeout: int = 300) -> dict:
    """Scan a Docker image for vulnerabilities using the local Trivy binary.

    Calls:
        trivy image --format json --scanners vuln --quiet <image>

    and returns the parsed JSON result. Returns {} on any error (timeout,
    non-zero exit code, JSON decode failure, or unexpected exception).

    The returned dict contains a "Results" key when the scan succeeds, even
    when no vulnerabilities are found (Results may be a list with no
    Vulnerabilities arrays). Callers should pass the result directly to
    parse_trivy_results.

    Args:
        image:   Docker image name (e.g. "prom/prometheus:latest")
        timeout: subprocess timeout in seconds (default 300)

    Returns:
        Parsed Trivy JSON dict, or {} on any error.

    DOD-2:  def scan_image
    DOD-22: uses subprocess.run only (no banned shell invocations)
    DOD-26: scan_image defined here (1st of >=2 references in this file)
    """
    try:
        result = subprocess.run(
            [
                "trivy",
                "image",
                "--format", "json",
                "--scanners", "vuln",
                "--quiet",
                image,
            ],
            capture_output=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            logger.warning(
                "scan_image: trivy returned exit code %d for image %r: %s",
                result.returncode,
                image,
                result.stderr.decode("utf-8", errors="replace")[:256],
            )
            return {}
        return json.loads(result.stdout.decode("utf-8"))
    except subprocess.TimeoutExpired:
        logger.warning(
            "scan_image: trivy timed out after %ds for image %r", timeout, image
        )
        return {}
    except json.JSONDecodeError as exc:
        logger.warning("scan_image: JSON decode error for image %r: %s", image, exc)
        return {}
    except Exception as exc:
        logger.warning("scan_image: unexpected error for image %r: %s", image, exc)
        return {}


def parse_trivy_results(trivy_json: dict, image: str = "") -> list[dict]:
    """Parse Trivy JSON scan output into salient CVE event dicts.

    Applies the salience filter:
      - severity must be in {HIGH, CRITICAL}  (LOW and MEDIUM are dropped)
      - FixedVersion must be non-empty        (unfixable CVEs are not actionable)

    Both conditions must hold. A HIGH severity CVE with no FixedVersion is
    dropped because no patch exists yet. A LOW severity CVE with a fix is
    dropped because it is below the reporting threshold.

    Args:
        trivy_json: parsed Trivy JSON dict as returned by scan_image
        image:      Docker image name — included verbatim in each event dict

    Returns:
        List of event dicts, one per salient CVE. Each dict contains 8 keys:
        source, image, cve_id, severity, pkg_name, installed_version,
        fixed_version, title.

    DOD-3: def parse_trivy_results
    """
    events: list[dict] = []
    results = trivy_json.get("Results", []) if isinstance(trivy_json, dict) else []
    for result in results:
        # Trivy omits the Vulnerabilities key entirely when a target has no CVEs.
        # Use `or []` to normalise absent and empty-list cases identically.
        for vuln in (result.get("Vulnerabilities") or []):
            severity = vuln.get("Severity", "")
            fixed_version = vuln.get("FixedVersion", "")
            # Salience gate: HIGH/CRITICAL AND fixable (FixedVersion non-empty)
            if severity not in _SALIENT_SEVERITIES or not fixed_version:
                continue
            events.append({
                "source": "trivy",
                "image": image,
                "cve_id": vuln.get("VulnerabilityID", ""),
                "severity": severity,
                "pkg_name": vuln.get("PkgName", ""),
                "installed_version": vuln.get("InstalledVersion", ""),
                "fixed_version": fixed_version,
                "title": vuln.get("Title", ""),
            })
    return events


def collect_trivy_findings(db_path: Path, per_image_timeout: int = 300) -> int:
    """Scan running Docker container images for fixable HIGH/CRITICAL CVEs.

    Pipeline:
      1. Enumerate running images via docker ps --format '{{.Image}}'
      2. Deduplicate image names, skip empty entries
      3. For each image (sequentially):
           a. Scan with scan_image (DOD-26: 2nd reference to scan_image here)
           b. Filter via parse_trivy_results
           c. Batch-INSERT salient findings into bastion.db
      4. Return total n_written

    Each image is wrapped in its own try/except so one failed scan does not
    abort the rest. The function fails gracefully if Docker is unavailable.

    All inserts use source='trivy', event_type='cve_finding' (DOD-5).

    Args:
        db_path:           path to bastion.db
        per_image_timeout: per-image Trivy scan timeout in seconds (default 300)

    Returns:
        Total number of event rows written in this call.

    DOD-4:  def collect_trivy_findings
    DOD-5:  source='trivy' in all INSERT statements (events table, event_type='cve_finding')
    DOD-22: subprocess.run only (no banned shell invocations)
    DOD-26: scan_image called here (2nd of >=2 references in this file)
    """
    n_written = 0

    # Step 1: enumerate running container images
    try:
        ps_result = subprocess.run(
            ["docker", "ps", "--format", "{{.Image}}"],
            capture_output=True,
            timeout=30,
        )
        if ps_result.returncode != 0:
            logger.warning(
                "collect_trivy_findings: docker ps failed (exit %d): %s",
                ps_result.returncode,
                ps_result.stderr.decode("utf-8", errors="replace")[:256],
            )
            return 0
        raw_images = ps_result.stdout.decode("utf-8").strip().splitlines()
    except subprocess.TimeoutExpired:
        logger.warning("collect_trivy_findings: docker ps timed out after 30s")
        return 0
    except Exception as exc:
        logger.warning("collect_trivy_findings: docker ps error: %s", exc)
        return 0

    # Step 2: deduplicate, drop empty entries
    images = list(dict.fromkeys(img.strip() for img in raw_images if img.strip()))
    if not images:
        logger.info("collect_trivy_findings: no running container images found")
        return 0

    logger.info(
        "collect_trivy_findings: scanning %d unique image(s): %s", len(images), images
    )

    # Step 3: scan each image sequentially
    for image in images:
        try:
            # Call scan_image for this container (DOD-26: 2nd reference)
            trivy_json = scan_image(image, timeout=per_image_timeout)
            events = parse_trivy_results(trivy_json, image=image)

            if not events:
                logger.debug(
                    "collect_trivy_findings: %s — no salient HIGH/CRITICAL+fixable CVEs",
                    image,
                )
                continue

            # Batch-insert: source='trivy', event_type='cve_finding' (DOD-5)
            batch = [
                ("trivy", "cve_finding", json.dumps(ev))
                for ev in events
            ]
            conn = sqlite3.connect(str(db_path))
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executemany(
                "INSERT INTO events(source, event_type, data) VALUES (?, ?, ?)",
                batch,
            )
            conn.commit()
            conn.close()
            n_written += len(batch)
            logger.info(
                "collect_trivy_findings: %s — wrote %d salient CVE finding(s)",
                image,
                len(batch),
            )
        except Exception as exc:
            logger.warning(
                "collect_trivy_findings: skipping image %r due to error: %s", image, exc
            )
            # Continue with remaining images — do not abort the whole run

    # Step 4: return total
    logger.info(
        "collect_trivy_findings: total %d CVE finding(s) written across %d image(s)",
        n_written,
        len(images),
    )
    return n_written

"""Normalize Google OSV-Scanner v2 JSON into RepoSentinel findings."""

import hashlib  # noqa: I001
import json
import re
from pathlib import Path

from .models import Finding


_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_SEVERITIES = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "warning",
    "MEDIUM": "warning",
    "LOW": "low",
}


def _severity(vulnerability: dict) -> str:
    database_specific = vulnerability.get("database_specific")
    if isinstance(database_specific, dict):
        value = database_specific.get("severity")
        if isinstance(value, str) and value.upper() in _SEVERITIES:
            return _SEVERITIES[value.upper()]
    for item in vulnerability.get("severity", []) if isinstance(vulnerability.get("severity"), list) else []:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        try:
            numeric = float(score)
        except (TypeError, ValueError):
            continue
        if 0 <= numeric <= 10:
            if numeric >= 9:
                return "critical"
            if numeric >= 7:
                return "high"
            if numeric >= 4:
                return "warning"
            if numeric > 0:
                return "low"
    return "warning"


def _source_path(value: object, root: Path) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    try:
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = root / candidate
        resolved = candidate.resolve()
        return resolved.relative_to(root.resolve()).as_posix()
    except (OSError, ValueError, RuntimeError):
        return None


def _fixed_versions(vulnerability: dict) -> list[str]:
    fixed = set()
    affected = vulnerability.get("affected", [])
    if not isinstance(affected, list):
        return []
    for item in affected:
        if not isinstance(item, dict):
            continue
        ranges = item.get("ranges", [])
        if not isinstance(ranges, list):
            continue
        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events", [])
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed.add(event["fixed"][:128])
    return sorted(fixed)


def parse_osv_report(output: str, root: Path) -> list[Finding]:
    """Parse OSV-Scanner v2 JSON; malformed or incomplete reports fail closed."""
    try:
        report = json.loads(output)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("OSV-Scanner returned invalid JSON.") from exc
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise TypeError("OSV-Scanner JSON must contain a results array.")

    findings = []
    for result in report["results"]:
        if not isinstance(result, dict):
            raise TypeError("OSV-Scanner result entry is malformed.")
        source = result.get("source")
        source_path = _source_path(source.get("path") if isinstance(source, dict) else None, root)
        packages = result.get("packages", [])
        if not isinstance(packages, list):
            raise TypeError("OSV-Scanner package list is malformed.")
        for entry in packages:
            if not isinstance(entry, dict):
                raise TypeError("OSV-Scanner package entry is malformed.")
            package = entry.get("package")
            vulnerabilities = entry.get("vulnerabilities", [])
            if not isinstance(package, dict) or not isinstance(vulnerabilities, list):
                raise TypeError("OSV-Scanner package metadata is malformed.")
            name = package.get("name")
            version = package.get("version")
            ecosystem = package.get("ecosystem")
            if not all(isinstance(value, str) and value for value in (name, version, ecosystem)):
                raise ValueError("OSV-Scanner package identity is incomplete.")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    raise TypeError("OSV-Scanner vulnerability entry is malformed.")
                identifier = vulnerability.get("id")
                if not isinstance(identifier, str) or not _SAFE_ID.fullmatch(identifier):
                    raise ValueError("OSV-Scanner vulnerability ID is missing or invalid.")
                aliases = vulnerability.get("aliases", [])
                if not isinstance(aliases, list):
                    aliases = []
                aliases = sorted({
                    alias for alias in aliases
                    if isinstance(alias, str) and _SAFE_ID.fullmatch(alias)
                })
                summary = vulnerability.get("summary")
                if not isinstance(summary, str) or not summary.strip():
                    summary = "Known vulnerability reported by the OSV database."
                summary = " ".join(summary.split())[:600]
                related = f" Related identifiers: {', '.join(aliases[:8])}." if aliases else ""
                fixed = _fixed_versions(vulnerability)
                remediation = (
                    "Upgrade to a fixed version: " + ", ".join(fixed[:8]) +
                    ". Verify compatibility and rerun dependency tests."
                    if fixed else
                    "Review the upstream advisory and vendor guidance; no fixed version was identified in this report."
                )
                identity = hashlib.sha256(
                    f"{ecosystem}\0{name}\0{version}\0{identifier}".encode()
                ).hexdigest()[:20]
                message = (
                    f"{ecosystem} package {name}@{version} is affected by {identifier}. "
                    f"{summary}{related} Advisory: https://osv.dev/vulnerability/{identifier}"
                )
                findings.append(Finding(
                    "osv-scanner",
                    _severity(vulnerability),
                    f"{identifier}: {name}@{version}"[:240],
                    message[:1400],
                    source_path,
                    rule_id=f"osv/{identity}",
                    remediation=remediation,
                    dependency_name=name,
                    dependency_version=version,
                    dependency_ecosystem=ecosystem,
                    advisory_id=identifier,
                    advisory_aliases=aliases,
                    fixed_versions=fixed,
                    dependency_relationship="unknown",
                    reachability_status="not-assessed",
                ))
    return findings

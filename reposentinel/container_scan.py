"""Explicit opt-in container image scanning through Trivy."""

import hashlib
import json
import re

from .models import Finding

_IMAGE_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "warning",
    "LOW": "info",
    "UNKNOWN": "info",
}


def validate_image_reference(image: str) -> str:
    """Accept a bounded Docker/OCI reference; reject flags, URLs, and whitespace."""
    if not isinstance(image, str) or not _IMAGE_REFERENCE.fullmatch(image):
        raise ValueError("Invalid container image reference; use a registry/repository[:tag|@digest] value.")
    if image.startswith("-") or "://" in image:
        raise ValueError("Container image references cannot be flags or URLs.")
    return image


def parse_trivy_report(output: str, image: str) -> list[Finding]:
    """Normalize Trivy JSON vulnerabilities into structured findings."""
    try:
        data = json.loads(output or "")
    except json.JSONDecodeError:
        return [Finding(
            "trivy-image", "warning", "Could not parse Trivy report",
            "Trivy returned invalid JSON; image vulnerability details are unavailable.",
        )]
    results = data.get("Results") if isinstance(data, dict) else None
    if results is None and isinstance(data, dict):
        return []
    if not isinstance(results, list):
        return [Finding(
            "trivy-image", "warning", "Invalid Trivy report",
            "Expected a Results array in Trivy JSON output.",
        )]

    image_fingerprint = hashlib.sha256(image.encode("utf-8")).hexdigest()[:12]
    findings = []
    for result in results:
        if not isinstance(result, dict):
            continue
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            vuln_id = str(vulnerability.get("VulnerabilityID") or "unknown-vulnerability")
            package = str(vulnerability.get("PkgName") or "unknown-package")
            installed = str(vulnerability.get("InstalledVersion") or "unknown")
            fixed = str(vulnerability.get("FixedVersion") or "no fixed version listed")
            raw_severity = str(vulnerability.get("Severity") or "UNKNOWN").upper()
            severity = _SEVERITY.get(raw_severity, "warning")
            title = str(vulnerability.get("Title") or f"{vuln_id} in {package}")
            findings.append(Finding(
                "trivy-image",
                severity,
                f"{title} ({package})",
                f"Image: {image}. Package: {package}. Vulnerability: {vuln_id}. Installed: {installed}. "
                f"Fixed version: {fixed}.",
                rule_id=f"trivy/{image_fingerprint}/{vuln_id}/{package}",
            ))
    return findings

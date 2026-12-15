"""Generate machine-readable scan evidence bundles with explicit scope limitations."""

import hashlib  # noqa: I001
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__


_INTERNAL_CONTROLS = [
    {
        "id": "RS-SECRET-WORKTREE-001",
        "name": "Working-tree secret scanning",
        "checks": ["gitleaks"],
        "finding_checks": ["gitleaks"],
    },
    {
        "id": "RS-SECRET-HISTORY-001",
        "name": "Git-history secret scanning",
        "checks": ["gitleaks-history"],
        "finding_checks": ["gitleaks-history"],
    },
    {
        "id": "RS-SAST-001",
        "name": "Static application security analysis",
        "checks": ["semgrep"],
        "finding_checks": ["semgrep"],
    },
    {
        "id": "RS-DEPENDENCY-PYTHON-001",
        "name": "Python dependency vulnerability audit",
        "checks": ["pip-audit"],
        "finding_checks": ["pip-audit"],
    },
    {
        "id": "RS-DEPENDENCY-NPM-001",
        "name": "JavaScript dependency vulnerability audit",
        "checks": ["npm-audit"],
        "finding_checks": ["npm-audit", "npm-lockfile"],
    },
    {
        "id": "RS-DEPENDENCY-OSV-001",
        "name": "Cross-ecosystem dependency vulnerability intelligence",
        "checks": ["osv-scanner"],
        "finding_checks": ["osv-scanner"],
    },
    {
        "id": "RS-WORKFLOW-POLICY-001",
        "name": "GitHub Actions workflow policy",
        "checks": ["local-policy"],
        "finding_checks": ["workflow-policy"],
    },
    {
        "id": "RS-CONTAINER-BUILD-001",
        "name": "Dockerfile hardening policy",
        "checks": ["dockerfile-policy"],
        "finding_checks": ["dockerfile-policy"],
    },
    {
        "id": "RS-KUBERNETES-POLICY-001",
        "name": "Kubernetes workload policy",
        "checks": ["kubernetes-policy"],
        "finding_checks": ["kubernetes-policy"],
    },
    {
        "id": "RS-INFRASTRUCTURE-POLICY-001",
        "name": "Terraform infrastructure policy",
        "checks": ["terraform-policy"],
        "finding_checks": ["terraform-policy"],
    },
    {
        "id": "RS-CONTAINER-IMAGE-001",
        "name": "Explicit container image vulnerability scan",
        "checks": ["trivy-image"],
        "finding_checks": ["trivy-image"],
    },
]


def _internal_control_evidence(result, checks: dict) -> list[dict]:
    evidence = []
    for control in _INTERNAL_CONTROLS:
        statuses = [checks.get(key, "not assessed") for key in control["checks"]]
        if all(status == "completed" for status in statuses):
            assessment = "assessed"
        elif any(status == "completed" for status in statuses):
            assessment = "partially_assessed"
        else:
            assessment = "not_assessed"

        matching = [
            finding for finding in result.findings
            if finding.check in control["finding_checks"]
        ]
        if matching and assessment == "not_assessed":
            assessment = "partially_assessed"
        if control["id"] == "RS-WORKFLOW-POLICY-001" and any(
            finding.title == "No GitHub Actions workflows" for finding in result.findings
        ):
            assessment = "not_applicable"
        active_count = sum(not finding.suppressed for finding in matching)
        suppressed_count = sum(finding.suppressed for finding in matching)
        if assessment == "assessed":
            state = "findings_detected" if active_count else "no_findings_detected"
        else:
            state = assessment
        evidence.append({
            "control_id": control["id"],
            "name": control["name"],
            "assessment": state,
            "check_statuses": dict(zip(control["checks"], statuses, strict=True)),
            "active_finding_count": active_count,
            "suppressed_finding_count": suppressed_count,
            "finding_fingerprints": [finding.fingerprint for finding in matching],
            "control_framework_mapping": None,
        })
    return evidence


def generate_evidence(result) -> dict:
    """Build a portable evidence bundle; it does not assert regulatory compliance."""
    report = result.to_dict()
    payload = {
        "schema": "urn:reposentinel:evidence:v1",
        "schema_version": 1,
        "tool": {"name": "RepoSentinel", "version": __version__},
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "scope": {
            "target": result.target,
            "scanned_at": report["scanned_at"],
            "checks": report["checks"],
            "limitations": [
                "Evidence covers only checks that ran and findings they reported.",
                "A check with no findings is not proof that its control is fully effective.",
                "This bundle is not a compliance certification or independent audit.",
                "Framework control mappings are intentionally omitted until validated against authoritative control requirements.",
            ],
        },
        "summary": {
            "finding_count": report["finding_count"],
            "actionable_count": report["actionable_count"],
            "suppressed_count": report["suppressed_count"],
            "baselined_count": report["baselined_count"],
            "observed_risk_index": report["observed_risk_index"],
            "observed_risk_rating": report["observed_risk_rating"],
            "risk_index_method": report["risk_index_method"],
        },
        "internal_control_evidence": _internal_control_evidence(result, report["checks"]),
        "findings": report["findings"],
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["integrity"] = {
        "algorithm": "sha256",
        "digest": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "signed": False,
        "note": "Digest detects accidental changes only when compared with a separately trusted copy; it is not a digital signature.",
    }
    return payload


def write_evidence(result, output: Path) -> int:
    """Write the evidence bundle and return its finding count."""
    bundle = generate_evidence(result)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bundle["summary"]["finding_count"]

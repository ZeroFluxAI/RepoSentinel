"""Shared finding and scan result models."""

import hashlib  # noqa: I001
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


_RISK_WEIGHTS = {"critical": 40, "high": 25, "warning": 10, "low": 3}

_EXPECTED_CHECKS = (
    "local-policy", "dockerfile-policy", "kubernetes-policy", "terraform-policy",
    "api-secrets", "appsec-code", "gitleaks", "gitleaks-history", "semgrep", "pip-audit", "npm-audit",
    "osv-scanner", "trivy-image",
)


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    message: str
    path: str | None = None
    line: int | None = None
    rule_id: str | None = None
    suppressed: bool = False
    baselined: bool = False
    baseline_checked: bool = False
    suppression_reason: str | None = None
    suppression_expires: str | None = None
    remediation: str | None = None
    ai_explanation: str | None = None
    triage_classification: str | None = None
    triage_note: str | None = None
    dependency_name: str | None = None
    dependency_version: str | None = None
    dependency_ecosystem: str | None = None
    advisory_id: str | None = None
    advisory_aliases: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    dependency_relationship: str = "unknown"
    reachability_status: str = "not-assessed"

    @property
    def fingerprint(self) -> str:
        """Stable identifier based on finding identity, not mutable message text."""
        identity = [
            self.check,
            self.rule_id or self.title,
            (self.path or "").replace("\\", "/"),
            self.line,
        ]
        payload = json.dumps(identity, ensure_ascii=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "fingerprint": self.fingerprint}


@dataclass
class ScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )

    def deduplicate_findings(self) -> None:
        """Keep the first occurrence of each stable finding identity."""
        unique = {}
        for finding in self.findings:
            unique.setdefault(finding.fingerprint, finding)
        self.findings = list(unique.values())

    @property
    def has_findings(self) -> bool:
        return any(item.severity.lower() != "info" and not item.suppressed for item in self.findings)

    @property
    def observed_risk_index(self) -> int:
        """Bounded, deterministic index of unsuppressed findings; not a security certification."""
        return min(
            100,
            sum(
                _RISK_WEIGHTS.get(item.severity.lower(), 0)
                for item in self.findings
                if not item.suppressed
            ),
        )

    @property
    def observed_risk_rating(self) -> str:
        """Describe the observed-risk index without implying that a low score is proof of safety."""
        score = self.observed_risk_index
        if score >= 75:
            return "critical"
        if score >= 40:
            return "high"
        if score >= 15:
            return "moderate"
        return "low"

    @property
    def scan_coverage(self) -> dict[str, Any]:
        """Summarize execution coverage without treating skipped checks as clean."""
        statuses = [str(self.checks.get(name, "missing status")).lower() for name in _EXPECTED_CHECKS]
        statuses.extend(
            str(value).lower() for name, value in self.checks.items()
            if name not in _EXPECTED_CHECKS
        )
        completed = sum(value == "completed" for value in statuses)
        skipped = sum(value.startswith("skipped") for value in statuses)
        partial = sum(value.startswith("partial") for value in statuses)
        failed = sum("error" in value or "failed" in value for value in statuses)
        not_applicable = sum(
            value.startswith(("not applicable", "not requested")) for value in statuses
        )
        unclassified = len(statuses) - completed - skipped - partial - failed - not_applicable
        applicable = max(0, len(statuses) - not_applicable)
        quick_skipped = sum("quick scan mode" in value for value in statuses)
        other_skipped = skipped - quick_skipped
        if not self.checks:
            state = "unknown"
        elif failed or partial or skipped or unclassified:
            state = (
                "limited"
                if quick_skipped and not (other_skipped or failed or partial or unclassified)
                else "incomplete"
            )
        else:
            state = "complete"
        missing_checks = [name for name in _EXPECTED_CHECKS if name not in self.checks]
        return {
            "state": state,
            "checks_total": len(statuses),
            "checks_missing": missing_checks,
            "checks_applicable": applicable,
            "checks_completed": completed,
            "checks_skipped": skipped,
            "checks_partial": partial,
            "checks_failed": failed,
            "checks_not_applicable": not_applicable,
            "checks_unclassified": unclassified,
            "completed_percent": (
                round(completed / applicable * 100) if applicable else 100 if statuses else 0
            ),
            "note": (
                "Coverage describes execution status only; it does not establish that the repository is secure."
            ),
        }

    def _finding_breakdown(self) -> dict[str, dict[str, Any]]:
        """Group findings by scanner and severity for transparent triage."""
        grouped: dict[str, dict[str, Any]] = {}
        for finding in self.findings:
            bucket = grouped.setdefault(
                finding.check,
                {"total": 0, "actionable": 0, "suppressed": 0, "by_severity": {}},
            )
            bucket["total"] += 1
            if finding.suppressed:
                bucket["suppressed"] += 1
            elif finding.severity.lower() != "info":
                bucket["actionable"] += 1
            severity = finding.severity.lower()
            bucket["by_severity"][severity] = bucket["by_severity"].get(severity, 0) + 1
        return {
            check: {
                **values,
                "by_severity": dict(sorted(values["by_severity"].items())),
            }
            for check, values in sorted(grouped.items())
        }

    def to_dict(self) -> dict[str, Any]:
        coverage = self.scan_coverage
        assessment_status = "inconclusive" if coverage["state"] != "complete" else "findings-based"
        return {
            "report_schema_version": 2,
            "target": self.target,
            "scanned_at": self.scanned_at,
            "checks": self.checks,
            "scan_coverage": coverage,
            "risk_assessment_status": assessment_status,
            "risk_assessment_note": (
                "The observed-risk rating is based only on detected findings. "
                "When coverage is incomplete, zero findings cannot establish low risk."
            ),
            "finding_count": len(self.findings),
            "actionable_count": sum(
                item.severity.lower() != "info" and not item.suppressed
                for item in self.findings
            ),
            "suppressed_count": sum(item.suppressed for item in self.findings),
            "baselined_count": sum(item.baselined for item in self.findings),
            "finding_breakdown": self._finding_breakdown(),
            "observed_risk_index": self.observed_risk_index,
            "observed_risk_rating": self.observed_risk_rating,
            "risk_index_method": {
                "version": 1,
                "weights": dict(_RISK_WEIGHTS),
                "cap": 100,
                "suppressed_findings_excluded": True,
                "baseline_findings_included": True,
                "note": "Heuristic triage aid based only on detected findings; not a probability, audit result, or proof of security.",
            },
            "findings": [item.to_dict() for item in self.findings],
        }

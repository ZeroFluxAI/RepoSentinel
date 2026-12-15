"""Shared finding and scan result models."""

import hashlib  # noqa: I001
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


_RISK_WEIGHTS = {"critical": 40, "high": 25, "warning": 10, "low": 3}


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scanned_at": self.scanned_at,
            "checks": self.checks,
            "finding_count": len(self.findings),
            "actionable_count": sum(
                item.severity.lower() != "info" and not item.suppressed
                for item in self.findings
            ),
            "suppressed_count": sum(item.suppressed for item in self.findings),
            "baselined_count": sum(item.baselined for item in self.findings),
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

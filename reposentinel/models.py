"""Shared finding and scan result models."""

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any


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

    def deduplicate_findings(self) -> None:
        """Keep the first occurrence of each stable finding identity."""
        unique = {}
        for finding in self.findings:
            unique.setdefault(finding.fingerprint, finding)
        self.findings = list(unique.values())

    @property
    def has_findings(self) -> bool:
        return any(item.severity.lower() != "info" and not item.suppressed for item in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "checks": self.checks,
            "finding_count": len(self.findings),
            "actionable_count": sum(
                item.severity.lower() != "info" and not item.suppressed
                for item in self.findings
            ),
            "suppressed_count": sum(item.suppressed for item in self.findings),
            "baselined_count": sum(item.baselined for item in self.findings),
            "findings": [item.to_dict() for item in self.findings],
        }

"""Shared finding and scan result models."""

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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "checks": self.checks,
            "finding_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
        }

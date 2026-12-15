"""Build trend summaries from previously exported RepoSentinel JSON reports."""

import json
from datetime import datetime, timezone
from pathlib import Path

from .models import _RISK_WEIGHTS


def snapshot_from_report(report: dict, source: str = "current") -> dict:
    if not isinstance(report, dict):
        raise ValueError(f"Trend input {source} must contain a JSON object.")
    scanned_at = report.get("scanned_at")
    if not isinstance(scanned_at, str):
        raise ValueError(f"Trend input {source} has no scanned_at timestamp; export a current JSON report.")
    try:
        timestamp = datetime.fromisoformat(scanned_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Trend input {source} has an invalid scanned_at timestamp.") from exc
    if timestamp.tzinfo is None:
        raise ValueError(f"Trend input {source} timestamp must include a timezone.")

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError(f"Trend input {source} must contain a findings array.")
    active = []
    for finding in findings:
        if not isinstance(finding, dict) or not isinstance(finding.get("severity"), str):
            raise ValueError(f"Trend input {source} contains a malformed finding.")
        if finding.get("suppressed") is not True and finding["severity"].lower() != "info":
            active.append(finding)

    severity_counts = {}
    for finding in active:
        severity = finding["severity"].lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    risk_index = report.get("observed_risk_index")
    if not isinstance(risk_index, int) or isinstance(risk_index, bool) or not 0 <= risk_index <= 100:
        risk_index = min(
            100,
            sum(_RISK_WEIGHTS.get(item["severity"].lower(), 0) for item in active),
        )

    return {
        "scanned_at": timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": source,
        "finding_count": len(findings),
        "actionable_count": len(active),
        "suppressed_count": sum(
            isinstance(item, dict) and item.get("suppressed") is True for item in findings
        ),
        "observed_risk_index": risk_index,
        "severity_counts": dict(sorted(severity_counts.items())),
    }


def load_trend_input(path: Path) -> dict:
    """Load one bounded JSON scan report without executing or following embedded paths."""
    try:
        if path.stat().st_size > 10_000_000:
            raise ValueError(f"Trend input {path} exceeds the 10 MB size limit.")
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read trend input {path} as valid UTF-8 JSON.") from exc
    return snapshot_from_report(report, path.name)


def generate_trends(reports: list[dict]) -> dict:
    """Sort validated snapshots and calculate deltas between the first and latest scan."""
    points = sorted(reports, key=lambda item: item["scanned_at"])
    if not points:
        raise ValueError("At least one scan report is required for trend analysis.")
    first = points[0]
    latest = points[-1]
    return {
        "schema_version": 1,
        "tool": "RepoSentinel",
        "snapshot_count": len(points),
        "points": points,
        "change_since_first_snapshot": {
            "actionable_count": latest["actionable_count"] - first["actionable_count"],
            "observed_risk_index": latest["observed_risk_index"] - first["observed_risk_index"],
        },
        "limitations": [
            "Trend comparisons are meaningful only when scanner coverage, configuration, and policy profiles are comparable.",
            "A lower count or risk index does not prove that the repository is secure.",
            "Snapshots are supplied JSON reports and are not independently authenticated.",
        ],
    }


def write_trends(reports: list[dict], output: Path) -> int:
    """Write a JSON trend report and return its snapshot count."""
    trend = generate_trends(reports)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(trend, indent=2) + "\n", encoding="utf-8")
    return trend["snapshot_count"]

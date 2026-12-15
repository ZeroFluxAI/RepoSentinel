"""GitHub Actions workflow-command annotations."""

from pathlib import Path

from .attack_paths import build_attack_paths
from .models import ScanResult


def _escape_property(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
        .replace('"', "%22")
    )


def _escape_message(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _file_property(path: str, root: Path) -> str | None:
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return candidate.resolve().relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return None


def github_annotations(result: ScanResult, attack_paths: dict | None = None) -> list[str]:
    """Create escaped annotations for new findings and evidence-backed risk candidates."""
    root = Path(result.target).resolve()
    if attack_paths is None:
        attack_paths = build_attack_paths(result.findings)

    commands = []
    for finding in result.findings:
        if finding.suppressed or finding.baselined:
            continue
        level = (
            "error" if finding.severity.lower() in {"critical", "high"}
            else "warning" if finding.severity.lower() == "warning"
            else "notice"
        )
        properties = []
        if finding.path:
            file_path = _file_property(finding.path, root)
            if file_path is not None:
                properties.append(f'file="{_escape_property(file_path)}"')
        if finding.line and finding.line > 0:
            properties.append(f"line={finding.line}")
        properties.append(f'title="{_escape_property(finding.title)}"')
        metadata = " " + ",".join(properties) if properties else ""
        message = finding.message
        if finding.remediation:
            message += "\nFix guidance: " + finding.remediation
        commands.append(f"::{level}{metadata}::{_escape_message(message)}")

    for candidate in attack_paths["candidates"]:
        new_evidence = [
            item for item in candidate["evidence"] if not item["baselined"]
        ]
        if not new_evidence:
            continue
        triage = candidate["triage"]
        level = (
            "error" if triage["priority"] in {"critical", "high"}
            else "warning" if triage["priority"] == "moderate"
            else "notice"
        )
        properties = []
        file_path = _file_property(candidate["file"], root)
        if file_path is None:
            continue
        properties.append(f'file="{_escape_property(file_path)}"')
        evidence_lines = [
            item["line"]
            for item in new_evidence
            if isinstance(item["line"], int) and item["line"] > 0
        ]
        line = min(evidence_lines) if evidence_lines else None
        if line is not None:
            properties.append(f"line={line}")
        title = (
            f"Risk candidate {candidate['id'][:12]}: "
            f"{triage['priority']} priority ({triage['score']}/100)"
        )
        properties.append(f'title="{_escape_property(title)}"')
        message = (
            "Low-confidence co-location candidate. "
            f"Categories: {', '.join(candidate['categories'])}. "
            f"Evidence findings: {len(new_evidence)}. "
            "Shared file location does not prove resource connectivity, "
            "reachability, or exploitability. Review the report evidence."
        )
        commands.append(
            f"::{level} " + ",".join(properties) + f"::{_escape_message(message)}"
        )
    return commands

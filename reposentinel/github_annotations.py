"""GitHub Actions workflow-command annotations."""

from pathlib import Path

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


def github_annotations(result: ScanResult) -> list[str]:
    """Create escaped workflow-command annotations for new, unsuppressed findings."""
    root = Path(result.target).resolve()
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
            candidate = Path(finding.path)
            if candidate.is_absolute():
                try:
                    file_path = candidate.resolve().relative_to(root).as_posix()
                except ValueError:
                    file_path = candidate.as_posix()
            else:
                file_path = candidate.as_posix()
            properties.append(f'file="{_escape_property(file_path)}"')
        if finding.line and finding.line > 0:
            properties.append(f"line={finding.line}")
        properties.append(f'title="{_escape_property(finding.title)}"')
        metadata = " " + ",".join(properties) if properties else ""
        message = finding.message
        if finding.remediation:
            message += "\nFix guidance: " + finding.remediation
        commands.append(f"::{level}{metadata}::{_escape_message(message)}")
    return commands

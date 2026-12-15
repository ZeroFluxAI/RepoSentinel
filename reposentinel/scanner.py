"""Repository scanning orchestration and local policy checks."""

import re
import shutil
import subprocess
from pathlib import Path

from .config import load_config
from .models import Finding, ScanResult

WORKFLOW_DIR = Path(".github/workflows")


def _run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # Commands are fixed by RepoSentinel; repository content is never interpolated into argv.
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False, timeout=180)


def _local_policy(root: Path, config: dict) -> list[Finding]:
    findings: list[Finding] = []
    workflows = root / WORKFLOW_DIR
    if not workflows.is_dir():
        findings.append(Finding("local-policy", "info", "No GitHub Actions workflows",
                                "No .github/workflows directory was found."))
        return findings

    for workflow in sorted(workflows.glob("*.y*ml")):
        try:
            content = workflow.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            findings.append(Finding("local-policy", "warning", "Workflow unreadable",
                                    "Could not read workflow as UTF-8.", str(workflow)))
            continue

        if (
            config["policy"].get("require_explicit_workflow_permissions", True)
            and not re.search(r"(?m)^permissions\s*:", content)
        ):
            findings.append(Finding(
                "local-policy", "warning", "Missing explicit workflow permissions",
                "Declare least-privilege top-level permissions for this workflow.",
                str(workflow),
            ))
        if (
            config["policy"].get("reject_write_all_workflow_permissions", True)
            and re.search(r"(?m)^\s*permissions\s*:\s*write-all\s*$", content)
        ):
            findings.append(Finding(
                "local-policy", "high", "Workflow grants write-all permissions",
                "Replace write-all with the minimum required permissions.",
                str(workflow),
            ))
    return findings


def _parse_semgrep(root: Path, result: subprocess.CompletedProcess[str]) -> list[Finding]:
    import json

    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return [Finding("semgrep", "warning", "Could not parse Semgrep output",
                        (result.stderr or "Semgrep returned invalid JSON.")[:500])]
    findings = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        findings.append(Finding(
            "semgrep",
            str(extra.get("severity", "warning")).lower(),
            str(extra.get("message", "Semgrep finding")),
            str(extra.get("metadata", {}).get("technology", "")) or str(extra.get("message", "")),
            item.get("path"),
            item.get("start", {}).get("line"),
            item.get("check_id"),
        ))
    return findings


def scan(root: Path, local_only: bool = False) -> ScanResult:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"Target is not a directory: {root}")
    config = load_config(root)
    result = ScanResult(target=str(root))
    checks = config["checks"]

    if checks.get("local_policy", True):
        result.findings.extend(_local_policy(root, config))
        result.checks["local-policy"] = "completed"

    if local_only:
        return result

    if checks.get("gitleaks", True):
        executable = shutil.which("gitleaks")
        if not executable:
            result.checks["gitleaks"] = "skipped: executable not installed"
        else:
            run = _run([executable, "dir", str(root), "--no-banner", "--redact"], root)
            if run.returncode not in (0, 1):
                result.findings.append(Finding("gitleaks", "warning", "Gitleaks execution error",
                                               (run.stderr or run.stdout)[:500]))
                result.checks["gitleaks"] = "error"
            else:
                result.checks["gitleaks"] = "completed"
                if run.returncode == 1:
                    result.findings.append(Finding("gitleaks", "high", "Potential secret detected",
                                                   "Gitleaks detected one or more possible secrets. Review its detailed output in CI."))

    if checks.get("semgrep", True):
        executable = shutil.which("semgrep")
        if not executable:
            result.checks["semgrep"] = "skipped: executable not installed"
        else:
            run = _run([executable, "scan", "--config", "auto", "--json", "--quiet", str(root)], root)
            if run.returncode not in (0, 1):
                result.findings.append(Finding("semgrep", "warning", "Semgrep execution error",
                                               (run.stderr or run.stdout)[:500]))
                result.checks["semgrep"] = "error"
            else:
                result.findings.extend(_parse_semgrep(root, run))
                result.checks["semgrep"] = "completed"

    if checks.get("pip_audit", True) and (root / "requirements.txt").exists():
        executable = shutil.which("pip-audit")
        if not executable:
            result.checks["pip-audit"] = "skipped: executable not installed"
        else:
            run = _run([executable, "-r", "requirements.txt", "--format", "json"], root)
            if run.returncode not in (0, 1):
                result.findings.append(Finding("pip-audit", "warning", "pip-audit execution error",
                                               (run.stderr or run.stdout)[:500]))
                result.checks["pip-audit"] = "error"
            else:
                result.checks["pip-audit"] = "completed"
                if run.returncode == 1:
                    result.findings.append(Finding("pip-audit", "high", "Dependency vulnerabilities reported",
                                                   "pip-audit reported one or more vulnerable dependencies. Review the CI artifact/log."))

    return result

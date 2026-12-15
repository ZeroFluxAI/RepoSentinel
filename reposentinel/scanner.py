"""Repository scanning orchestration and local policy checks."""

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from .config import load_config
from .models import Finding, ScanResult

WORKFLOW_DIR = Path(".github/workflows")


def _run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # Commands are fixed by RepoSentinel; repository content is never interpolated into argv.
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False, timeout=180)


def _workflow_policy(workflow: Path, content: str, config: dict) -> list[Finding]:
    """Evaluate workflow permissions from parsed YAML, never from text-pattern matches."""
    try:
        document = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        return [Finding(
            "workflow-policy", "high", "Invalid workflow YAML",
            "The workflow could not be parsed as valid YAML; review its syntax before relying on policy checks.",
            str(workflow), line, "workflow/invalid-yaml",
        )]

    if document is None:
        document = {}
    if not isinstance(document, dict):
        return [Finding(
            "workflow-policy", "high", "Invalid workflow document",
            "A GitHub Actions workflow must have a YAML mapping at its document root.",
            str(workflow), rule_id="workflow/invalid-root",
        )]

    findings: list[Finding] = []
    has_permissions = "permissions" in document
    permissions = document.get("permissions")

    if config["policy"].get("require_explicit_workflow_permissions", True) and not has_permissions:
        findings.append(Finding(
            "workflow-policy", "warning", "Missing explicit workflow permissions",
            "Declare top-level least-privilege permissions for this workflow.",
            str(workflow), rule_id="workflow/missing-permissions",
        ))

    if has_permissions and permissions is None:
        findings.append(Finding(
            "workflow-policy", "warning", "Empty workflow permissions declaration",
            "Use an explicit permissions mapping or a documented read-all/write-all value.",
            str(workflow), rule_id="workflow/invalid-permissions",
        ))

    if (
        config["policy"].get("reject_write_all_workflow_permissions", True)
        and isinstance(permissions, str)
        and permissions.lower() == "write-all"
    ):
        findings.append(Finding(
            "workflow-policy", "high", "Workflow grants write-all permissions",
            "Replace write-all with the minimum required permissions.",
            str(workflow), rule_id="workflow/write-all",
        ))

    if has_permissions and permissions is not None and not isinstance(permissions, (dict, str)):
        findings.append(Finding(
            "workflow-policy", "high", "Invalid workflow permissions format",
            "Workflow permissions must be a mapping, read-all, or write-all.",
            str(workflow), rule_id="workflow/invalid-permissions",
        ))

    if isinstance(permissions, str) and permissions.lower() not in {"read-all", "write-all"}:
        findings.append(Finding(
            "workflow-policy", "high", "Invalid workflow permissions value",
            "A scalar permissions value must be read-all or write-all.",
            str(workflow), rule_id="workflow/invalid-permissions",
        ))

    return findings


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
        findings.extend(_workflow_policy(workflow, content, config))
    return findings


def _parse_semgrep(result: subprocess.CompletedProcess[str]) -> list[Finding]:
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
                result.findings.extend(_parse_semgrep(run))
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

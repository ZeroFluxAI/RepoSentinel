"""Repository scanning orchestration and local policy checks."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import hcl2
import yaml
from hcl2 import SerializationOptions
from lark.exceptions import UnexpectedInput

from .api_secrets import scan_api_secrets
from .appsec_code import scan_appsec_code
from .config import load_config
from .container_scan import parse_trivy_report, validate_image_reference
from .models import Finding, ScanResult
from .osv import parse_osv_report
from .remediation import add_remediation_guidance
from .suppressions import apply_suppressions

WORKFLOW_DIR = Path(".github/workflows")


def _ports_include_sensitive_access(ports) -> bool:
    """Return whether port values include SSH, RDP, or an all-port range."""
    for raw_port in ports:
        value = str(raw_port).strip()
        if value in {"*", "0-65535", "22", "3389"}:
            return True
        match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", value)
        if match:
            start, end = (int(part) for part in match.groups())
            if start <= end and any(start <= port <= end for port in (22, 3389)):
                return True
    return False


class _UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""

    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in mapping
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found an unhashable mapping key",
                    key_node.start_mark,
                ) from exc
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _UniqueKeyLoader.construct_mapping,
)


def _run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # Commands are fixed by RepoSentinel; repository content is never interpolated into argv.
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True, check=False, timeout=180)


def _run_optional(
    command: list[str], cwd: Path
) -> subprocess.CompletedProcess[str] | None:
    """Run an optional scanner without allowing one tool timeout to abort the whole scan."""
    try:
        return _run(command, cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _workflow_action_references(document):
    """Yield static GitHub Actions uses references from nested workflow structures."""
    if isinstance(document, dict):
        for key, value in document.items():
            if key == "uses" and isinstance(value, str):
                yield value
            else:
                yield from _workflow_action_references(value)
    elif isinstance(document, list):
        for value in document:
            yield from _workflow_action_references(value)


def _workflow_policy(workflow: Path, content: str, config: dict) -> list[Finding]:
    """Evaluate workflow permissions from parsed YAML, never from text-pattern matches."""
    try:
        document = yaml.load(content, Loader=_UniqueKeyLoader)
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
            "workflow-policy", "high" if config["policy"].get("strict_mode") else "warning",
            "Missing explicit workflow permissions",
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

    if isinstance(permissions, dict):
        for scope, level in permissions.items():
            if str(level).lower() not in {"read", "write", "none"}:
                findings.append(Finding(
                    "workflow-policy", "high", f"Invalid permission level for {scope}",
                    "Each workflow permission must be set to read, write, or none.",
                    str(workflow), rule_id=f"workflow/invalid-permission-level/{scope}",
                ))

    if config["policy"].get("require_pinned_actions", True):
        for action in _workflow_action_references(document):
            if action.startswith(("./", "docker://")):
                continue
            reference = action.rsplit("@", 1)[1] if "@" in action else ""
            if re.fullmatch(r"[0-9a-fA-F]{40}", reference):
                continue
            safe_action = re.sub(r"[\\x00-\\x1f\\x7f]", "?", action)[:180]
            digest = hashlib.sha256(action.encode("utf-8")).hexdigest()[:12]
            findings.append(Finding(
                "workflow-policy",
                "high" if config["policy"].get("strict_mode") else "warning",
                f"GitHub Action is not pinned to a full commit SHA: {safe_action}",
                "Pin external actions and reusable workflows to a full 40-character commit SHA. Keep the human-readable release tag in a comment and update pins through a reviewed process.",
                str(workflow),
                rule_id=f"workflow/unpinned-action/{digest}",
            ))

    jobs = document.get("jobs", {})
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            if not isinstance(job, dict) or "permissions" not in job:
                continue
            job_permissions = job.get("permissions")
            if (
                config["policy"].get("reject_write_all_workflow_permissions", True)
                and isinstance(job_permissions, str)
                and job_permissions.lower() == "write-all"
            ):
                findings.append(Finding(
                    "workflow-policy", "high", f"Job {job_name} grants write-all permissions",
                    "Replace job-level write-all with the minimum required permissions.",
                    str(workflow), rule_id=f"workflow/job-write-all/{job_name}",
                ))
            if isinstance(job_permissions, dict):
                for scope, level in job_permissions.items():
                    if str(level).lower() not in {"read", "write", "none"}:
                        findings.append(Finding(
                            "workflow-policy", "high",
                            f"Job {job_name} has invalid permission level for {scope}",
                            "Each job permission must be set to read, write, or none.",
                            str(workflow),
                            rule_id=f"workflow/job-invalid-permission/{job_name}/{scope}",
                        ))

    return findings


def _npm_lockfile_policy(root: Path) -> list[Finding]:
    """Check npm lockfile consistency and reject insecure HTTP package sources."""
    package_json = root / "package.json"
    lockfile = root / "package-lock.json"
    if not lockfile.is_file():
        return []
    try:
        lock = json.loads(lockfile.read_text(encoding="utf-8"))
        if not isinstance(lock, dict) or not isinstance(lock.get("packages"), dict):
            raise TypeError("package-lock.json must contain a packages object (lockfile v2 or v3).")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError) as exc:
        return [Finding(
            "npm-lockfile", "high", "Invalid npm lockfile",
            str(exc) if isinstance(exc, TypeError) else
            "package-lock.json could not be read as valid JSON; dependency integrity cannot be checked.",
            "package-lock.json", rule_id="npm/lockfile-invalid",
        )]

    findings: list[Finding] = []
    root_package = lock["packages"].get("")
    if not isinstance(root_package, dict):
        findings.append(Finding(
            "npm-lockfile", "warning", "Missing npm lockfile root metadata",
            "The lockfile has no packages[''] root entry; manifest-to-lockfile consistency cannot be verified.",
            "package-lock.json", rule_id="npm/lockfile-root-missing",
        ))
    elif package_json.is_file():
        try:
            manifest = json.loads(package_json.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise TypeError("package.json must contain a JSON object.")
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
            findings.append(Finding(
                "npm-lockfile", "warning", "Invalid npm package manifest",
                "package.json could not be read as a JSON object; lockfile consistency cannot be verified.",
                "package.json", rule_id="npm/manifest-invalid",
            ))
        else:
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                declared = manifest.get(section, {}) or {}
                locked = root_package.get(section, {}) or {}
                if not isinstance(declared, dict) or not isinstance(locked, dict):
                    findings.append(Finding(
                        "npm-lockfile", "warning", f"Invalid {section} metadata",
                        f"The {section} section must be an object in both package.json and the lockfile root entry.",
                        "package-lock.json", rule_id=f"npm/lockfile-section-invalid/{section}",
                    ))
                    continue
                for name, version_range in declared.items():
                    if locked.get(name) != version_range:
                        findings.append(Finding(
                            "npm-lockfile", "warning", f"npm lockfile out of sync: {name}",
                            f"The {section} declaration for {name} differs between package.json and package-lock.json.",
                            "package-lock.json", rule_id=f"npm/lockfile-out-of-sync/{section}/{name}",
                        ))

    for package_path, package in lock["packages"].items():
        if not isinstance(package, dict):
            continue
        resolved = package.get("resolved")
        if not isinstance(resolved, str):
            continue
        parsed = urlsplit(resolved)
        if parsed.scheme.lower() == "http":
            findings.append(Finding(
                "npm-lockfile", "high", "Insecure HTTP package source",
                "A dependency is resolved over unencrypted HTTP. Use an HTTPS registry or a trusted local source.",
                str(package_path) or "package-lock.json",
                rule_id=f"npm/insecure-resolved-url/{hashlib.sha256(resolved.encode()).hexdigest()[:16]}",
            ))
    return findings


def _local_policy(root: Path, config: dict) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_npm_lockfile_policy(root))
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


def _parse_semgrep(
    result: subprocess.CompletedProcess[str], root: Path | None = None
) -> list[Finding]:
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return [Finding("semgrep", "warning", "Could not parse Semgrep output",
                        "Semgrep returned invalid JSON; detailed findings are unavailable.")]
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return [Finding("semgrep", "warning", "Invalid Semgrep report", "Expected a results array in Semgrep JSON output.")]
    findings = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra", {})
        if not isinstance(extra, dict):
            extra = {}
        start = item.get("start", {})
        if not isinstance(start, dict):
            start = {}
        metadata = extra.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        raw_severity = str(extra.get("severity", "WARNING")).upper()
        severity = {"ERROR": "high", "WARNING": "warning", "INFO": "info"}.get(
            raw_severity, "warning"
        )
        findings.append(Finding(
            "semgrep",
            severity,
            str(extra.get("message", "Semgrep finding")),
            str(metadata.get("technology", "")) or str(extra.get("message", "")),
            _normalize_repo_path(item.get("path"), root),
            start.get("line"),
            item.get("check_id"),
        ))
    return findings


def _normalize_repo_path(path: object, root: Path | None) -> str | None:
    """Store scanner evidence paths relative to the scanned repository."""
    if not path:
        return None
    candidate = Path(str(path))
    if root is not None and candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(root.resolve()).as_posix()
        except (OSError, RuntimeError, ValueError):
            pass
    return candidate.as_posix()


def _is_generated_i18n_digest(
    path: str | None, rule_id: str, secret: object, match: object,
    root: Path | None = None, line_number: object = None,
) -> bool:
    """Recognize only a narrow localization-digest shape; never suppress it.

    The classification is a review hint. It remains a high-severity actionable
    finding because a digest-shaped value could still be a credential.
    """
    if path != "packages/i18n/src/i18n.lock" or rule_id != "generic-api-key":
        return False
    line = match.strip() if isinstance(match, str) and len(match) <= 2048 else ""
    # Gitleaks is invoked with --redact, so the JSON Secret/Match fields may
    # contain redacted text. Re-read only the reported source line instead.
    if root is not None and isinstance(line_number, int) and line_number > 0:
        try:
            target = (root / path).resolve()
            target.relative_to(root.resolve())
            source_lines = target.read_text(encoding="utf-8").splitlines()
            if line_number <= len(source_lines):
                line = source_lines[line_number - 1].strip()
        except (OSError, UnicodeError, RuntimeError, ValueError):
            return False
    entry = re.fullmatch(
        r"""["']([A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)+)["']\s*:\s*["']([0-9a-f]{32})["'],?""",
        line,
    )
    if entry is None:
        return False
    if (
        isinstance(secret, str)
        and re.fullmatch(r"[0-9a-f]{32}", secret)
        and entry.group(2) != secret
    ):
        return False
    key_segments = re.split(r"[._-]", entry.group(1).lower())
    sensitive_terms = ("api", "key", "token", "secret", "password", "credential", "auth", "private")
    return not any(term in segment for segment in key_segments for term in sensitive_terms)


def _parse_gitleaks(report: str, root: Path | None = None) -> list[Finding]:
    """Normalize Gitleaks JSON without ever copying secret or match values."""
    try:
        data = json.loads(report)
    except json.JSONDecodeError:
        return [Finding("gitleaks", "warning", "Could not parse Gitleaks report",
                        "Gitleaks produced invalid JSON; secret details were not included.")]
    if not isinstance(data, list):
        return [Finding("gitleaks", "warning", "Invalid Gitleaks report",
                        "Expected a JSON array; secret details were not included.")]
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "gitleaks/secret-detected")
        description = str(item.get("Description") or rule_id)
        path = _normalize_repo_path(item.get("File"), root)
        line = item.get("StartLine")
        digest_hint = _is_generated_i18n_digest(
            path, rule_id, item.get("Secret"), item.get("Match"), root, line
        )
        findings.append(Finding(
            "gitleaks", "high", f"Potential secret: {description}",
            "A possible secret was detected. The secret value and matched text are intentionally redacted.",
            path,
            line if isinstance(line, int) and line > 0 else None,
            rule_id,
            triage_classification="likely-generated-i18n-digest" if digest_hint else None,
            triage_note=(
                "The finding matches a generated localization digest shape. This is a triage hint only: "
                "the finding remains actionable and must be reviewed; no suppression was applied."
                if digest_hint else None
            ),
        ))
    return findings


def _parse_pip_audit(result: subprocess.CompletedProcess[str]) -> list[Finding]:
    """Normalize pip-audit JSON into one redacted finding per vulnerability."""
    try:
        data = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        return [Finding("pip-audit", "warning", "Could not parse pip-audit output",
                        "pip-audit returned invalid JSON; dependency details are unavailable.")]
    dependencies = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(dependencies, list):
        return [Finding("pip-audit", "warning", "Invalid pip-audit report",
                        "Expected a dependencies array in pip-audit JSON output.")]
    findings = []
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            continue
        name = str(dependency.get("name") or "unknown-package")
        version = str(dependency.get("version") or "unknown")
        vulnerabilities = dependency.get("vulns") or []
        if not isinstance(vulnerabilities, list):
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            vuln_id = str(vulnerability.get("id") or "unknown-vulnerability")
            aliases = vulnerability.get("aliases") or []
            fixes = vulnerability.get("fix_versions") or []
            alias_text = ", ".join(str(value) for value in aliases if value) or "none listed"
            fix_text = ", ".join(str(value) for value in fixes if value) or "no fix version listed"
            findings.append(Finding(
                "pip-audit", "warning", f"Vulnerable dependency: {name}",
                f"Installed version: {version}. Advisory: {vuln_id}. Aliases: {alias_text}. "
                f"Fix versions: {fix_text}. Severity is not assigned from this pip-audit JSON record; "
                "review the advisory before upgrading.",
                rule_id=vuln_id,
            ))
    return findings



def _parse_npm_audit(output: str) -> list[Finding]:
    """Normalize npm audit JSON into one finding per affected package."""
    try:
        data = json.loads(output or "")
    except json.JSONDecodeError:
        return [Finding("npm-audit", "warning", "Could not parse npm audit output",
                        "npm audit returned invalid JSON; dependency details are unavailable.")]
    vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulnerabilities, dict):
        return [Finding("npm-audit", "warning", "Invalid npm audit report",
                        "Expected a vulnerabilities mapping in npm audit JSON output.")]
    severity_map = {
        "critical": "critical",
        "high": "high",
        "moderate": "warning",
        "low": "info",
        "info": "info",
    }
    findings = []
    for package, vulnerability in vulnerabilities.items():
        if not isinstance(vulnerability, dict):
            continue
        severity_text = str(vulnerability.get("severity") or "unknown").lower()
        severity = severity_map.get(severity_text, "warning")
        via = vulnerability.get("via") or []
        advisories = []
        if isinstance(via, list):
            for item in via:
                if isinstance(item, dict):
                    title = item.get("title")
                    source = item.get("source")
                    if title:
                        advisories.append(str(title))
                    elif source:
                        advisories.append(str(source))
        advisory_text = "; ".join(advisories[:3]) or "advisory details unavailable"
        affected_range = str(vulnerability.get("range") or "not specified")
        fix = vulnerability.get("fixAvailable")
        fix_text = "available" if fix is True or isinstance(fix, dict) else (
            "not reported" if fix is False or fix is None else "unknown"
        )
        findings.append(Finding(
            "npm-audit", severity, f"Vulnerable npm dependency: {package}",
            f"Severity: {severity_text}. Affected range: {affected_range}. "
            f"Advisories: {advisory_text}. Fix available: {fix_text}.",
            rule_id=f"npm/{package}",
        ))
    return findings



def _dockerfile_files(root: Path) -> list[Path]:
    """Find Dockerfiles throughout the repository without traversing generated trees."""
    candidates = []
    for current, directories, filenames in os.walk(root):
        directories[:] = sorted(
            name for name in directories if name not in _SCAN_EXCLUDED_DIRS
        )
        for filename in filenames:
            if filename.startswith("Dockerfile") or filename.endswith(".Dockerfile"):
                candidate = Path(current) / filename
                # Do not follow repository-controlled symlinks outside the scan root.
                if candidate.is_symlink():
                    continue
                try:
                    candidate.resolve().relative_to(root.resolve())
                except (OSError, RuntimeError, ValueError):
                    continue
                if candidate.is_file():
                    candidates.append(candidate)
    return sorted(candidates)


def _dockerfile_policy(root: Path, strict: bool = False) -> list[Finding]:
    """Check high-signal Dockerfile hardening practices across the repository."""
    candidates = _dockerfile_files(root)
    findings = []
    for dockerfile in candidates:
        if not dockerfile.is_file():
            continue
        try:
            lines = dockerfile.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            findings.append(Finding(
                "dockerfile-policy", "warning", "Dockerfile unreadable",
                "Could not read Dockerfile as UTF-8.", str(dockerfile),
            ))
            continue
        # USER state resets at every FROM; only the final stage determines
        # the default runtime identity of the resulting image.
        final_stage_has_user = False
        for line_number, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()
            if upper.startswith("FROM "):
                final_stage_has_user = False
            if upper.startswith("USER "):
                final_stage_has_user = True
                identity = line.split(None, 1)[1].split("#", 1)[0].strip().lower()
                if identity.split(":", 1)[0] in {"root", "0"}:
                    findings.append(Finding(
                        "dockerfile-policy", "high", "Container explicitly runs as root",
                        "Use a dedicated non-root user unless root is required and justified.",
                        str(dockerfile), line_number, "dockerfile/user-root",
                    ))
            if upper.startswith("FROM "):
                parts = line.split()[1:]
                image = next((part for part in parts if not part.startswith("--")), "")
                if image and image.lower() != "scratch" and "@sha256:" not in image:
                    final_component = image.rsplit("/", 1)[-1]
                    if ":" not in final_component or final_component.endswith(":latest"):
                        findings.append(Finding(
                            "dockerfile-policy", "warning", "Container base image is not pinned",
                            "Use an explicit version tag or immutable digest instead of an implicit/latest tag.",
                            str(dockerfile), line_number, "dockerfile/unpinned-base-image",
                        ))
                    elif "$" not in image and ":" in final_component:
                        findings.append(Finding(
                            "dockerfile-policy", "warning",
                            "Container base image uses a mutable tag",
                            "Image tags can be moved or replaced. Pin the base image to a verified immutable sha256 digest and review its provenance.",
                            str(dockerfile), line_number,
                            "dockerfile/mutable-base-image",
                        ))
            if upper.startswith("ADD ") and any(
                token.lower().startswith(("http://", "https://")) for token in line.split()[1:]
            ):
                findings.append(Finding(
                    "dockerfile-policy", "warning", "Dockerfile downloads remote content with ADD",
                    "Prefer a verified download step with checksum validation and COPY.",
                    str(dockerfile), line_number, "dockerfile/remote-add",
                ))
        if not final_stage_has_user:
            findings.append(Finding(
                "dockerfile-policy", "warning" if strict else "info",
                "Final Dockerfile stage has no USER instruction",
                "The runtime identity depends on the base image and runtime configuration; verify it is non-root.",
                str(dockerfile), rule_id="dockerfile/missing-user",
            ))
    return findings



def _kubernetes_policy(root: Path) -> list[Finding]:
    """Inspect common Kubernetes workload manifests for high-signal pod risks."""
    candidates = set(root.glob("*.yaml")) | set(root.glob("*.yml"))
    for directory in ("k8s", "kubernetes", "deploy"):
        for pattern in ("*.yaml", "*.yml"):
            candidates.update(root.glob(f"{directory}/**/{pattern}"))
    findings = []
    workload_kinds = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}
    for manifest in sorted(candidates):
        try:
            documents = yaml.load_all(
                manifest.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader
            )
            for document in documents:
                if not isinstance(document, dict) or document.get("kind") not in workload_kinds:
                    continue
                kind = document["kind"]
                metadata = document.get("metadata", {})
                resource_name = str(metadata.get("name") or kind) if isinstance(metadata, dict) else kind
                spec = document.get("spec", {})
                if not isinstance(spec, dict):
                    continue
                if kind == "Pod":
                    pod_spec = spec
                elif kind == "CronJob":
                    job_template = spec.get("jobTemplate")
                    job_spec = job_template.get("spec") if isinstance(job_template, dict) else None
                    template = job_spec.get("template") if isinstance(job_spec, dict) else None
                    pod_spec = template.get("spec") if isinstance(template, dict) else {}
                else:
                    template = spec.get("template")
                    pod_spec = template.get("spec") if isinstance(template, dict) else {}
                if not isinstance(pod_spec, dict):
                    continue
                if pod_spec.get("automountServiceAccountToken") is True:
                    findings.append(Finding(
                        "kubernetes-policy", "warning",
                        f"{resource_name} explicitly mounts its service-account token",
                        "Disable automountServiceAccountToken when the workload does not need Kubernetes API credentials; use a dedicated least-privilege service account when access is required.",
                        str(manifest),
                        rule_id=f"kubernetes/service-account-token-automount/{resource_name}",
                    ))
                if pod_spec.get("hostNetwork") is True:
                    findings.append(Finding(
                        "kubernetes-policy", "high", f"{resource_name} uses host networking",
                        "Review whether hostNetwork is required; it reduces network isolation.",
                        str(manifest), rule_id=f"kubernetes/host-network/{resource_name}",
                    ))
                if pod_spec.get("hostPID") is True or pod_spec.get("hostIPC") is True:
                    findings.append(Finding(
                        "kubernetes-policy", "high", f"{resource_name} shares host namespaces",
                        "Avoid hostPID/hostIPC unless explicitly required and risk-reviewed.",
                        str(manifest), rule_id=f"kubernetes/host-namespace/{resource_name}",
                    ))
                if pod_spec.get("shareProcessNamespace") is True:
                    findings.append(Finding(
                        "kubernetes-policy", "warning",
                        f"{resource_name} shares its process namespace between containers",
                        "Containers in this Pod can inspect processes in the shared Pod process namespace. Enable this only when inter-container process visibility is required.",
                        str(manifest),
                        rule_id=f"kubernetes/shared-process-namespace/{resource_name}",
                    ))
                for volume in pod_spec.get("volumes", []) or []:
                    if isinstance(volume, dict) and isinstance(volume.get("hostPath"), dict):
                        volume_name = str(volume.get("name") or "unnamed")
                        findings.append(Finding(
                            "kubernetes-policy", "high", f"{resource_name} mounts a hostPath volume",
                            "HostPath exposes node filesystem paths to the workload; use a safer volume type where possible.",
                            str(manifest), rule_id=f"kubernetes/host-path/{resource_name}/{volume_name}",
                        ))
                pod_security = pod_spec.get("securityContext", {})
                if not isinstance(pod_security, dict):
                    pod_security = {}
                for field_name in ("containers", "initContainers", "ephemeralContainers"):
                    for container in pod_spec.get(field_name, []) or []:
                        if not isinstance(container, dict):
                            continue
                        container_name = str(container.get("name") or field_name)
                        security = container.get("securityContext", {})
                        if not isinstance(security, dict):
                            security = {}
                        prefix = f"{resource_name}/{container_name}"
                        ports = container.get("ports", []) or []
                        if isinstance(ports, dict):
                            ports = [ports]
                        for port in ports:
                            if not isinstance(port, dict):
                                continue
                            host_port = port.get("hostPort")
                            if (
                                isinstance(host_port, int)
                                and not isinstance(host_port, bool)
                                and 1 <= host_port <= 65535
                            ):
                                findings.append(Finding(
                                    "kubernetes-policy", "warning",
                                    f"{prefix} publishes a host port",
                                    f"hostPort {host_port} binds a workload port to the Kubernetes node. Review hostIP, node firewall rules, and whether direct node-port exposure is required.",
                                    str(manifest),
                                    rule_id=f"kubernetes/host-port/{prefix}/{host_port}",
                                ))
                        seccomp = security.get(
                            "seccompProfile", pod_security.get("seccompProfile", {})
                        )
                        if isinstance(seccomp, dict) and str(
                            seccomp.get("type", "")
                        ).strip().lower() == "unconfined":
                            findings.append(Finding(
                                "kubernetes-policy", "high",
                                f"{prefix} disables the seccomp profile",
                                "Use a RuntimeDefault or reviewed Localhost seccomp profile instead of Unconfined.",
                                str(manifest),
                                rule_id=f"kubernetes/seccomp-unconfined/{prefix}",
                            ))
                        if str(security.get("procMount", "")).strip().lower() == "unmasked":
                            findings.append(Finding(
                                "kubernetes-policy", "high",
                                f"{prefix} requests an unmasked proc mount",
                                "Avoid procMount: Unmasked because it exposes additional process filesystem paths.",
                                str(manifest),
                                rule_id=f"kubernetes/proc-mount-unmasked/{prefix}",
                            ))
                        windows_options = security.get(
                            "windowsOptions", pod_security.get("windowsOptions", {})
                        )
                        if (
                            isinstance(windows_options, dict)
                            and windows_options.get("hostProcess") is True
                        ):
                            findings.append(Finding(
                                "kubernetes-policy", "high",
                                f"{prefix} runs as a Windows HostProcess container",
                                "Windows HostProcess containers share the host process namespace and require tightly controlled node-level privileges.",
                                str(manifest),
                                rule_id=f"kubernetes/windows-host-process/{prefix}",
                            ))
                        capabilities = security.get("capabilities", {})
                        if isinstance(capabilities, dict):
                            added_capabilities = capabilities.get("add", []) or []
                            if isinstance(added_capabilities, str):
                                added_capabilities = [added_capabilities]
                            if any(
                                str(capability).strip().upper() == "ALL"
                                for capability in added_capabilities
                            ):
                                findings.append(Finding(
                                    "kubernetes-policy", "high",
                                    f"{prefix} adds all Linux capabilities",
                                    "Avoid adding ALL Linux capabilities. Grant only the specific capabilities required by the workload.",
                                    str(manifest),
                                    rule_id=f"kubernetes/all-capabilities/{prefix}",
                                ))
                        if security.get("privileged") is True:
                            findings.append(Finding(
                                "kubernetes-policy", "high", f"{prefix} runs privileged",
                                "Remove privileged mode unless it is essential and explicitly approved.",
                                str(manifest), rule_id=f"kubernetes/privileged/{prefix}",
                            ))
                        if security.get("allowPrivilegeEscalation") is not False:
                            findings.append(Finding(
                                "kubernetes-policy", "warning", f"{prefix} does not disable privilege escalation",
                                "Set allowPrivilegeEscalation to false unless a documented exception is required.",
                                str(manifest), rule_id=f"kubernetes/privilege-escalation/{prefix}",
                            ))
                        if security.get("readOnlyRootFilesystem") is not True:
                            findings.append(Finding(
                                "kubernetes-policy", "warning", f"{prefix} does not use a read-only root filesystem",
                                "Set readOnlyRootFilesystem to true where the workload supports it.",
                                str(manifest), rule_id=f"kubernetes/read-only-root-filesystem/{prefix}",
                            ))
                        effective_run_as_user = security.get(
                            "runAsUser", pod_security.get("runAsUser")
                        )
                        if (
                            isinstance(effective_run_as_user, int)
                            and not isinstance(effective_run_as_user, bool)
                            and effective_run_as_user == 0
                        ):
                            findings.append(Finding(
                                "kubernetes-policy", "high",
                                f"{prefix} explicitly runs as UID 0",
                                "Use a non-zero runAsUser and enforce runAsNonRoot where compatible.",
                                str(manifest),
                                rule_id=f"kubernetes/run-as-root/{prefix}",
                            ))
                        if security.get("runAsNonRoot", pod_security.get("runAsNonRoot")) is not True:
                            findings.append(Finding(
                                "kubernetes-policy", "warning", f"{prefix} does not enforce non-root execution",
                                "Set runAsNonRoot: true at pod or container level where compatible.",
                                str(manifest), rule_id=f"kubernetes/run-as-non-root/{prefix}",
                            ))
        except (OSError, UnicodeError, yaml.YAMLError):
            findings.append(Finding(
                "kubernetes-policy", "warning", "Kubernetes manifest could not be parsed",
                "Review the YAML syntax and encoding before relying on manifest policy checks.",
                str(manifest), rule_id="kubernetes/invalid-yaml",
            ))
    return findings




_SCAN_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", "node_modules",
    ".terraform", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".next", ".nuxt", ".turbo", ".cache", "dist", "build", "coverage",
    "vendor", "site-packages", "target",
})


def _terraform_files(root: Path) -> list[Path]:
    """Walk once while pruning generated and dependency directories."""
    candidates = []
    for current, directories, filenames in os.walk(root):
        directories[:] = sorted(
            name for name in directories if name not in _SCAN_EXCLUDED_DIRS
        )
        for filename in filenames:
            if filename.endswith(".tf"):
                candidates.append(Path(current) / filename)
    return sorted(candidates)


def _terraform_policy(root: Path) -> list[Finding]:
    """Inspect Terraform resources for high-signal public-access and privilege risks."""
    candidates = _terraform_files(root)
    findings = []
    for manifest in sorted(candidates):
        try:
            document = hcl2.loads(
                manifest.read_text(encoding="utf-8"),
                serialization_options=SerializationOptions(
                    explicit_blocks=False,
                    with_comments=False,
                    strip_string_quotes=True,
                ),
            )
        except (OSError, UnicodeError):
            findings.append(Finding(
                "terraform-policy", "warning", "Terraform file unreadable",
                "Could not read Terraform source as UTF-8.", str(manifest),
                rule_id="terraform/unreadable",
            ))
            continue
        except (UnexpectedInput, ValueError):
            findings.append(Finding(
                "terraform-policy", "warning", "Terraform syntax could not be parsed",
                "The Terraform file could not be parsed; policy coverage for this file is incomplete.",
                str(manifest), rule_id="terraform/invalid-hcl",
            ))
            continue

        for block in document.get("resource", []) or []:
            if not isinstance(block, dict):
                continue
            for resource_type, instances in block.items():
                if not isinstance(instances, dict):
                    continue
                for resource_name, attributes in instances.items():
                    if not isinstance(attributes, dict):
                        continue
                    identity = f"{resource_type}/{resource_name}"

                    if resource_type == "azurerm_storage_account":
                        network_rules = attributes.get("network_rules", []) or []
                        if isinstance(network_rules, dict):
                            network_rules = [network_rules]
                        allows_all_networks = any(
                            isinstance(rule, dict)
                            and str(rule.get("default_action", "")).strip().lower() == "allow"
                            for rule in network_rules
                        )
                        if allows_all_networks:
                            findings.append(Finding(
                                "terraform-policy", "warning",
                                f"{identity} allows unrestricted network access",
                                "The storage account network rule default action is Allow. Use a Deny default and explicitly authorize required virtual networks or IP ranges.",
                                str(manifest),
                                rule_id=f"terraform/azure-storage-network-default-allow/{resource_name}",
                            ))
                        weak_storage_settings = []
                        if attributes.get("https_traffic_only_enabled") is False:
                            weak_storage_settings.append("HTTPS-only traffic is disabled")
                        if attributes.get("allow_nested_items_to_be_public") is True:
                            weak_storage_settings.append("anonymous blob/container access is enabled")
                        tls_version = str(attributes.get("min_tls_version", "")).upper()
                        if tls_version and tls_version not in {"TLS1_2", "TLS1_3"}:
                            weak_storage_settings.append(f"minimum TLS version is {tls_version}")
                        if weak_storage_settings:
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} has insecure Azure Storage settings",
                                "; ".join(weak_storage_settings) + ". Enforce HTTPS, disable anonymous access, and require TLS 1.2 or newer.",
                                str(manifest),
                                rule_id=f"terraform/azure-storage-hardening/{resource_name}",
                            ))

                    if resource_type in {"azurerm_key_vault", "azurerm_mssql_server", "azurerm_cosmosdb_account"}:
                        public_network = attributes.get("public_network_access_enabled") is True
                        network_acls = attributes.get("network_acls", []) or []
                        if isinstance(network_acls, dict):
                            network_acls = [network_acls]
                        allows_all_networks = any(
                            isinstance(acl, dict)
                            and str(acl.get("default_action", "")).strip().lower() == "allow"
                            for acl in network_acls
                        )
                        if public_network or allows_all_networks:
                            exposed_settings = []
                            if public_network:
                                exposed_settings.append("public network access is enabled")
                            if allows_all_networks:
                                exposed_settings.append("network ACL default action is Allow")
                            findings.append(Finding(
                                "terraform-policy", "warning",
                                f"{identity} permits public network access",
                                "; ".join(exposed_settings)
                                + ". Restrict access with private endpoints or explicit network ACLs; confirm the intended exposure before changing deployment settings.",
                                str(manifest),
                                rule_id=f"terraform/azure-public-network-access/{resource_name}",
                            ))

                    if resource_type == "azurerm_network_security_rule":
                        source_prefixes = attributes.get("source_address_prefixes") or []
                        if isinstance(source_prefixes, str):
                            source_prefixes = [source_prefixes]
                        source_prefix = attributes.get("source_address_prefix")
                        if isinstance(source_prefix, str):
                            source_prefixes.append(source_prefix)
                        public_sources = {"*", "internet", "0.0.0.0/0", "::/0"}
                        public_source = any(
                            str(prefix).strip().lower() in public_sources
                            for prefix in source_prefixes
                        )
                        allowed_inbound = (
                            str(attributes.get("direction", "")).lower() == "inbound"
                            and str(attributes.get("access", "")).lower() == "allow"
                        )
                        destination_ports = attributes.get("destination_port_ranges") or attributes.get(
                            "destination_port_range", []
                        )
                        if isinstance(destination_ports, str):
                            destination_ports = [destination_ports]
                        if public_source and allowed_inbound and _ports_include_sensitive_access(
                            destination_ports
                        ):
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} exposes sensitive Azure ingress publicly",
                                "An allow rule exposes SSH, RDP, or all ports to a public source. Restrict source address prefixes.",
                                str(manifest),
                                rule_id=f"terraform/azure-public-ingress/{resource_name}",
                            ))

                    if resource_type == "google_compute_firewall":
                        direction = str(attributes.get("direction", "INGRESS")).strip().upper()
                        if direction != "INGRESS" or attributes.get("disabled") is True:
                            continue
                        source_ranges = attributes.get("source_ranges", []) or []
                        if isinstance(source_ranges, str):
                            source_ranges = [source_ranges]
                        public_source = any(
                            source in {"0.0.0.0/0", "::/0"} for source in source_ranges
                        )
                        allowed_rules = attributes.get("allow", []) or []
                        if isinstance(allowed_rules, dict):
                            allowed_rules = [allowed_rules]
                        for index, allowed in enumerate(allowed_rules):
                            if not public_source or not isinstance(allowed, dict):
                                continue
                            protocol = str(allowed.get("protocol", "")).lower()
                            ports = allowed.get("ports", []) or []
                            if isinstance(ports, str):
                                ports = [ports]
                            exposed = protocol in {"all", "icmp"} or (
                                protocol in {"tcp", "udp"}
                                and (not ports or _ports_include_sensitive_access(ports))
                            )
                            if exposed:
                                findings.append(Finding(
                                    "terraform-policy", "high",
                                    f"{identity} exposes sensitive GCP ingress publicly",
                                    "A public firewall rule exposes SSH, RDP, or an unrestricted protocol. Restrict source ranges and allowed ports.",
                                    str(manifest),
                                    rule_id=f"terraform/gcp-public-ingress/{resource_name}/{index}",
                                ))

                    if resource_type == "google_sql_database_instance":
                        settings_blocks = attributes.get("settings", []) or []
                        if isinstance(settings_blocks, dict):
                            settings_blocks = [settings_blocks]
                        for settings in settings_blocks:
                            if not isinstance(settings, dict):
                                continue
                            ip_blocks = settings.get("ip_configuration", []) or []
                            if isinstance(ip_blocks, dict):
                                ip_blocks = [ip_blocks]
                            for ip_config in ip_blocks:
                                if not isinstance(ip_config, dict) or ip_config.get("ipv4_enabled") is not True:
                                    continue
                                networks = ip_config.get("authorized_networks", []) or []
                                if isinstance(networks, dict):
                                    networks = [networks]
                                public_networks = [
                                    item for item in networks
                                    if isinstance(item, dict)
                                    and str(item.get("value", "")).strip() in {"0.0.0.0/0", "::/0"}
                                ]
                                if public_networks:
                                    findings.append(Finding(
                                        "terraform-policy", "high",
                                        f"{identity} allows unrestricted public SQL network access",
                                        "A Cloud SQL authorized network allows all IPv4 or IPv6 addresses. Replace the unrestricted CIDR with narrowly scoped trusted ranges or use private IP connectivity.",
                                        str(manifest),
                                        rule_id=f"terraform/gcp-sql-public-network/{resource_name}",
                                    ))
                                    break
                            else:
                                continue
                            break

                    if resource_type in {
                        "google_storage_bucket_iam_member",
                        "google_storage_bucket_iam_binding",
                    }:
                        role = str(attributes.get("role", "")).strip().lower()
                        members = attributes.get("member") or attributes.get("members") or []
                        if isinstance(members, str):
                            members = [members]
                        public_read_roles = {
                            "roles/storage.objectviewer",
                            "roles/storage.objectadmin",
                            "roles/storage.admin",
                            "roles/storage.legacybucketreader",
                            "roles/storage.legacyobjectreader",
                            "roles/storage.legacybucketowner",
                        }
                        public_principals = {"allusers", "allauthenticatedusers"}
                        if role in public_read_roles and any(
                            str(member).strip().lower() in public_principals
                            for member in members
                        ):
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} grants public access to Google Cloud Storage",
                                "A public principal has a bucket role that can expose stored objects. Remove allUsers/allAuthenticatedUsers and grant access to specific identities.",
                                str(manifest),
                                rule_id=f"terraform/gcp-storage-public-iam/{resource_name}",
                            ))

                    if resource_type == "aws_s3_bucket_policy":
                        raw_policy = attributes.get("policy")
                        try:
                            policy_document = json.loads(raw_policy) if isinstance(raw_policy, str) else None
                        except json.JSONDecodeError:
                            policy_document = None
                        statements = (
                            policy_document.get("Statement", [])
                            if isinstance(policy_document, dict) else []
                        )
                        if isinstance(statements, dict):
                            statements = [statements]
                        if isinstance(statements, list):
                            for index, statement in enumerate(statements):
                                if not isinstance(statement, dict):
                                    continue
                                if str(statement.get("Effect", "")).strip().lower() != "allow":
                                    continue
                                if statement.get("Condition"):
                                    continue
                                principal = statement.get("Principal")
                                aws_principal = (
                                    principal.get("AWS")
                                    if isinstance(principal, dict) else principal
                                )
                                principals = (
                                    aws_principal if isinstance(aws_principal, list)
                                    else [aws_principal]
                                )
                                if any(str(value).strip() == "*" for value in principals):
                                    findings.append(Finding(
                                        "terraform-policy", "high",
                                        f"{identity} grants access to a public S3 principal",
                                        "A static bucket policy contains an Allow statement for Principal '*'. Restrict the principal and review any required access conditions.",
                                        str(manifest),
                                        rule_id=f"terraform/aws-s3-public-policy/{resource_name}/{index}",
                                    ))

                    if resource_type == "aws_s3_bucket_public_access_block":
                        disabled_controls = [
                            key for key in (
                                "block_public_acls",
                                "block_public_policy",
                                "ignore_public_acls",
                                "restrict_public_buckets",
                            )
                            if attributes.get(key) is False
                        ]
                        if disabled_controls:
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} disables S3 public-access protections",
                                "Enable all S3 Block Public Access controls. Disabled controls: "
                                + ", ".join(disabled_controls) + ".",
                                str(manifest),
                                rule_id=f"terraform/aws-s3-public-access-block/{resource_name}",
                            ))

                    if resource_type == "aws_db_instance":
                        if attributes.get("publicly_accessible") is True:
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} is publicly accessible",
                                "Keep database instances in private subnets unless public access is explicitly required and tightly restricted.",
                                str(manifest),
                                rule_id=f"terraform/aws-rds-public/{resource_name}",
                            ))
                        if attributes.get("storage_encrypted") is False:
                            findings.append(Finding(
                                "terraform-policy", "high",
                                f"{identity} has storage encryption disabled",
                                "Enable storage encryption for the database instance.",
                                str(manifest),
                                rule_id=f"terraform/aws-rds-unencrypted/{resource_name}",
                            ))

                    if resource_type == "aws_ebs_volume" and attributes.get("encrypted") is False:
                        findings.append(Finding(
                            "terraform-policy", "high",
                            f"{identity} has volume encryption disabled",
                            "Enable EBS volume encryption and use an approved KMS key where required.",
                            str(manifest),
                            rule_id=f"terraform/aws-ebs-unencrypted/{resource_name}",
                        ))

                    if resource_type == "aws_kms_key" and attributes.get("enable_key_rotation") is False:
                        key_spec = str(attributes.get("key_spec", "SYMMETRIC_DEFAULT")).strip().upper()
                        if key_spec in {"SYMMETRIC_DEFAULT", "SYMMETRIC_ENCRYPT_DECRYPT"}:
                            findings.append(Finding(
                                "terraform-policy", "warning",
                                f"{identity} has automatic key rotation disabled",
                                "Enable automatic annual rotation for eligible symmetric KMS encryption keys, or document the reason rotation is intentionally disabled.",
                                str(manifest),
                                rule_id=f"terraform/aws-kms-key-rotation-disabled/{resource_name}",
                            ))

                    if resource_type in {"aws_s3_bucket", "aws_s3_bucket_acl"}:
                        acl = attributes.get("acl")
                        if isinstance(acl, str) and acl.lower() in {
                            "public-read", "public-read-write", "authenticated-read"
                        }:
                            findings.append(Finding(
                                "terraform-policy", "high", f"{identity} has a public S3 ACL",
                                "Remove public ACL access and prefer S3 Block Public Access with least-privilege bucket policies.",
                                str(manifest), rule_id=f"terraform/s3-public-acl/{resource_name}",
                            ))

                    if resource_type == "aws_security_group":
                        ingress_rules = attributes.get("ingress", []) or []
                        if isinstance(ingress_rules, dict):
                            ingress_rules = [ingress_rules]
                        for index, rule in enumerate(ingress_rules):
                            if not isinstance(rule, dict):
                                continue
                            cidrs = rule.get("cidr_blocks", []) or []
                            ipv6_cidrs = rule.get("ipv6_cidr_blocks", []) or []
                            if isinstance(cidrs, str):
                                cidrs = [cidrs]
                            if isinstance(ipv6_cidrs, str):
                                ipv6_cidrs = [ipv6_cidrs]
                            public = any(value in {"0.0.0.0/0", "::/0"} for value in [*cidrs, *ipv6_cidrs])
                            if not public:
                                continue
                            protocol = str(rule.get("protocol", "")).lower()
                            try:
                                start = int(rule.get("from_port", -1))
                                end = int(rule.get("to_port", -1))
                            except (TypeError, ValueError):
                                start, end = -1, -1
                            exposed = protocol == "-1" or (
                                start <= end and (
                                    start == 0 and end == 65535
                                    or any(start <= port <= end for port in (22, 3389))
                                )
                            )
                            if exposed:
                                findings.append(Finding(
                                    "terraform-policy", "high",
                                    f"{identity} exposes sensitive ingress publicly",
                                    "A security-group ingress rule exposes SSH, RDP, or all protocols to the internet. Restrict source CIDRs.",
                                    str(manifest),
                                    rule_id=f"terraform/aws-public-ingress/{resource_name}/{index}",
                                ))

                    if resource_type == "aws_instance" and attributes.get("associate_public_ip_address") is True:
                        findings.append(Finding(
                            "terraform-policy", "warning", f"{identity} assigns a public IP",
                            "Verify the instance requires direct internet reachability; prefer private subnets and controlled egress.",
                            str(manifest), rule_id=f"terraform/aws-public-ip/{resource_name}",
                        ))

                    if resource_type == "aws_iam_role":
                        raw_trust_policy = attributes.get("assume_role_policy")
                        try:
                            trust_document = (
                                json.loads(raw_trust_policy)
                                if isinstance(raw_trust_policy, str) else None
                            )
                        except json.JSONDecodeError:
                            trust_document = None
                        trust_statements = (
                            trust_document.get("Statement", [])
                            if isinstance(trust_document, dict) else []
                        )
                        if isinstance(trust_statements, dict):
                            trust_statements = [trust_statements]
                        if isinstance(trust_statements, list):
                            for index, statement in enumerate(trust_statements):
                                if not isinstance(statement, dict):
                                    continue
                                if str(statement.get("Effect", "")).strip().lower() != "allow":
                                    continue
                                if statement.get("Condition"):
                                    continue
                                actions = statement.get("Action", [])
                                actions = [actions] if isinstance(actions, str) else actions
                                if not any(
                                    str(action).strip().lower() in {
                                        "sts:assumerole", "sts:*", "*"
                                    }
                                    for action in actions
                                ):
                                    continue
                                principal = statement.get("Principal")
                                aws_principal = (
                                    principal.get("AWS")
                                    if isinstance(principal, dict) else principal
                                )
                                principals = (
                                    aws_principal if isinstance(aws_principal, list)
                                    else [aws_principal]
                                )
                                if any(str(value).strip() == "*" for value in principals):
                                    findings.append(Finding(
                                        "terraform-policy", "high",
                                        f"{identity} trusts any AWS principal",
                                        "The static role trust policy allows an unconditional wildcard AWS principal to assume the role. Restrict trusted account, role, or federated identities and add required conditions.",
                                        str(manifest),
                                        rule_id=f"terraform/aws-iam-role-wildcard-trust/{resource_name}/{index}",
                                    ))

                    if resource_type == "aws_iam_policy":
                        policy = attributes.get("policy")
                        statements = policy.get("Statement", []) if isinstance(policy, dict) else []
                        if isinstance(statements, dict):
                            statements = [statements]
                        if isinstance(statements, list):
                            for index, statement in enumerate(statements):
                                if not isinstance(statement, dict) or str(statement.get("Effect", "")).lower() != "allow":
                                    continue
                                actions = statement.get("Action", [])
                                resources = statement.get("Resource", [])
                                actions = [actions] if isinstance(actions, str) else actions
                                resources = [resources] if isinstance(resources, str) else resources
                                if "*" in actions and "*" in resources:
                                    findings.append(Finding(
                                        "terraform-policy", "high",
                                        f"{identity} grants wildcard IAM access",
                                        "An IAM policy allows every action on every resource. Scope actions and resources explicitly.",
                                        str(manifest),
                                        rule_id=f"terraform/aws-iam-wildcard/{resource_name}/{index}",
                                    ))
    return findings

def _load_gitleaks_report(
    report_path: Path, check: str, root: Path | None = None
) -> tuple[list[Finding], bool]:
    """Load a Gitleaks report and fail closed when it is missing or malformed."""
    try:
        report = report_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return [Finding(
            check, "warning", "Gitleaks report unavailable",
            "The scanner did not produce a readable report; this check cannot be treated as clean.",
        )], False
    findings = _parse_gitleaks(
        report, root if check == "gitleaks" else None
    )
    parse_failed = bool(findings) and findings[0].title in {
        "Could not parse Gitleaks report", "Invalid Gitleaks report"
    }
    for finding in findings:
        finding.check = check
    return findings, not parse_failed


def scan(
    root: Path,
    local_only: bool = False,
    profile: str = "balanced",
    images: list[str] | None = None,
    respect_repository_config: bool = True,
    progress_callback=None,
) -> ScanResult:
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"Target is not a directory: {root}")
    config = load_config(root, profile=profile, respect_repository_config=respect_repository_config)
    image_references = [validate_image_reference(item) for item in (images or [])]
    if local_only and image_references:
        raise ValueError("Container image scanning requires external scanners; remove --local-only.")
    result = ScanResult(target=str(root))
    checks = config["checks"]
    check_names = {
        "local_policy": "local-policy",
        "api_secrets": "api-secrets",
        "appsec_code": "appsec-code",
        "dockerfile_policy": "dockerfile-policy",
        "kubernetes_policy": "kubernetes-policy",
        "terraform_policy": "terraform-policy",
        "gitleaks": "gitleaks",
        "gitleaks_history": "gitleaks-history",
        "semgrep": "semgrep",
        "pip_audit": "pip-audit",
        "npm_audit": "npm-audit",
        "osv_scanner": "osv-scanner",
    }
    for config_name, report_name in check_names.items():
        if not checks.get(config_name, True):
            result.checks[report_name] = "skipped: disabled in configuration"

    def report_progress(stage: str) -> None:
        if progress_callback is not None:
            progress_callback(stage)

    if checks.get("local_policy", True):
        report_progress("Repository policy and workflow checks")
        result.findings.extend(_local_policy(root, config))
        result.checks["local-policy"] = "completed"

    if checks.get("dockerfile_policy", True):
        report_progress("Dockerfile security checks")
        result.findings.extend(_dockerfile_policy(root, strict=config["policy"].get("strict_mode", False)))
        result.checks["dockerfile-policy"] = "completed"

    if checks.get("kubernetes_policy", True):
        report_progress("Kubernetes manifest checks")
        result.findings.extend(_kubernetes_policy(root))
        result.checks["kubernetes-policy"] = "completed"

    if checks.get("terraform_policy", True):
        report_progress("Terraform infrastructure checks")
        result.findings.extend(_terraform_policy(root))
        result.checks["terraform-policy"] = "completed"

    if checks.get("appsec_code", True):
        report_progress("Built-in application code security checks")
        result.findings.extend(scan_appsec_code(root))
        result.checks["appsec-code"] = "completed"
    else:
        result.checks["appsec-code"] = "skipped: disabled in configuration"

    if checks.get("api_secrets", True):
        report_progress("Built-in API key and credential detection")
        result.findings.extend(scan_api_secrets(root))
        result.checks["api-secrets"] = "completed"
    else:
        result.checks["api-secrets"] = "skipped: disabled in configuration"

    if local_only:
        # Make the deliberately limited scan scope explicit in every report.
        for name in ("gitleaks", "semgrep", "osv-scanner"):
            if checks.get(name.replace("-", "_"), True):
                result.checks[name] = "skipped: quick scan mode (built-in checks only)"
            else:
                result.checks[name] = "skipped: disabled in configuration"
        if checks.get("gitleaks_history", True):
            result.checks["gitleaks-history"] = "skipped: quick scan mode (built-in checks only)"
        else:
            result.checks["gitleaks-history"] = "skipped: disabled in configuration"
        if checks.get("pip_audit", True):
            result.checks["pip-audit"] = "skipped: quick scan mode (built-in checks only)"
        else:
            result.checks["pip-audit"] = "skipped: disabled in configuration"
        if checks.get("npm_audit", True):
            result.checks["npm-audit"] = "skipped: quick scan mode (built-in checks only)"
        else:
            result.checks["npm-audit"] = "skipped: disabled in configuration"
        result.checks["trivy-image"] = "not requested"
        report_progress("Finalizing findings and risk correlations")
        add_remediation_guidance(result)
        apply_suppressions(result, config.get("suppressions", []))
        result.deduplicate_findings()
        return result

    if checks.get("gitleaks", True):
        report_progress("Secret detection")
        executable = shutil.which("gitleaks")
        if not executable:
            result.checks["gitleaks"] = "skipped: executable not installed"
            if checks.get("gitleaks_history", True):
                result.checks["gitleaks-history"] = "skipped: Gitleaks executable not installed"
        else:
            with tempfile.TemporaryDirectory(prefix="reposentinel-gitleaks-") as temp_dir:
                report_path = Path(temp_dir) / "gitleaks-report.json"
                run = _run_optional([
                    executable, "dir", "--no-banner", "--redact",
                    "--report-format", "json", "--report-path", str(report_path), str(root),
                ], root)
                if run is None or run.returncode not in (0, 1):
                    result.findings.append(Finding(
                        "gitleaks", "warning", "Gitleaks execution error",
                        "Gitleaks could not complete the scan; command output was withheld to prevent secret disclosure.",
                    ))
                    result.checks["gitleaks"] = "error"
                else:
                    parsed, report_ok = _load_gitleaks_report(report_path, "gitleaks", root)
                    result.findings.extend(parsed)
                    result.checks["gitleaks"] = "completed" if report_ok else "error"

            if checks.get("gitleaks_history", True):
                git = shutil.which("git")
                if not git:
                    result.checks["gitleaks-history"] = "skipped: git executable not installed"
                else:
                    git_check = _run_optional(
                        [git, "-C", str(root), "rev-parse", "--is-inside-work-tree"], root
                    )
                    if git_check is None:
                        result.findings.append(Finding(
                            "gitleaks-history", "warning", "Git history inspection error",
                            "Git could not inspect repository metadata within the execution boundary.",
                        ))
                        result.checks["gitleaks-history"] = "error"
                    elif git_check.returncode != 0 or git_check.stdout.strip() != "true":
                        result.checks["gitleaks-history"] = "skipped: target is not a Git repository"
                    else:
                        shallow_check = _run_optional(
                            [git, "-C", str(root), "rev-parse", "--is-shallow-repository"], root
                        )
                        if shallow_check is None or shallow_check.returncode != 0:
                            result.findings.append(Finding(
                                "gitleaks-history", "warning", "Git history inspection error",
                                "Git could not determine whether repository history is shallow.",
                            ))
                            result.checks["gitleaks-history"] = "error"
                        else:
                            is_shallow = shallow_check.stdout.strip() == "true"
                            if is_shallow:
                                result.findings.append(Finding(
                                    "gitleaks-history", "warning", "Git history is shallow",
                                    "Only commits available in this shallow clone can be scanned; fetch full history for complete coverage.",
                                ))
                            with tempfile.TemporaryDirectory(prefix="reposentinel-git-history-") as temp_dir:
                                report_path = Path(temp_dir) / "gitleaks-history.json"
                                history_run = _run_optional([
                                    executable, "git", "--no-banner", "--redact",
                                    "--report-format", "json", "--report-path", str(report_path), str(root),
                                ], root)
                                if history_run is None or history_run.returncode not in (0, 1):
                                    result.findings.append(Finding(
                                        "gitleaks-history", "warning", "Gitleaks history scan error",
                                        "Gitleaks could not complete the history scan; command output was withheld.",
                                    ))
                                    result.checks["gitleaks-history"] = "error"
                                else:
                                    parsed, report_ok = _load_gitleaks_report(
                                        report_path, "gitleaks-history", root
                                    )
                                    result.findings.extend(parsed)
                                    result.checks["gitleaks-history"] = (
                                        "error" if not report_ok
                                        else "partial: shallow repository" if is_shallow
                                        else "completed"
                                    )

    if not checks.get("gitleaks", True) and checks.get("gitleaks_history", True):
        result.checks["gitleaks-history"] = "skipped: Gitleaks check is disabled"

    if checks.get("semgrep", True):
        report_progress("Semgrep code analysis")
        executable = shutil.which("semgrep")
        if not executable:
            result.checks["semgrep"] = "skipped: executable not installed"
        else:
            command = [executable, "scan", "--config", "auto", "--json", "--quiet", "--no-git-ignore"]
            for excluded in sorted(_SCAN_EXCLUDED_DIRS):
                command.extend(["--exclude", f"**/{excluded}/**"])
            command.append(str(root))
            run = _run_optional(command, root)
            if run is None or run.returncode not in (0, 1):
                result.findings.append(Finding("semgrep", "warning", "Semgrep execution error",
                                               "Semgrep could not complete the scan; diagnostic output was withheld."))
                result.checks["semgrep"] = "error"
            else:
                parsed = _parse_semgrep(run, root)
                result.findings.extend(parsed)
                invalid_report = bool(parsed) and parsed[0].title in {
                    "Could not parse Semgrep output", "Invalid Semgrep report"
                }
                result.checks["semgrep"] = "error" if invalid_report else "completed"

    requirements_files = sorted(root.glob("requirements*.txt"))
    if checks.get("pip_audit", True) and not requirements_files:
        result.checks["pip-audit"] = "not applicable: no root requirements*.txt files"
    elif checks.get("pip_audit", True):
        report_progress("Python dependency audit")
        executable = shutil.which("pip-audit")
        if not executable:
            result.checks["pip-audit"] = "skipped: executable not installed"
        else:
            audit_errors = 0
            for manifest in requirements_files:
                run = _run_optional([
                    executable, "-r", manifest.name, "--format", "json"
                ], root)
                if run is None or run.returncode not in (0, 1):
                    audit_errors += 1
                    result.findings.append(Finding(
                        "pip-audit", "warning", "pip-audit execution error",
                        f"pip-audit could not complete the scan for {manifest.name}; diagnostic output was withheld.",
                        str(manifest.relative_to(root)),
                    ))
                else:
                    parsed = _parse_pip_audit(run)
                    result.findings.extend(parsed)
                    if parsed and parsed[0].title in {
                        "Could not parse pip-audit output", "Invalid pip-audit report"
                    }:
                        audit_errors += 1
            result.checks["pip-audit"] = "error" if audit_errors else "completed"


    if checks.get("npm_audit", True) and not (root / "package-lock.json").is_file():
        result.checks["npm-audit"] = "not applicable: no package-lock.json"
    if checks.get("npm_audit", True) and (root / "package-lock.json").is_file():
        report_progress("npm dependency audit")
        executable = shutil.which("npm")
        if not executable:
            result.checks["npm-audit"] = "skipped: npm executable not installed"
        else:
            run = _run_optional([
                executable, "audit", "--json", "--package-lock-only",
                "--registry=https://registry.npmjs.org",
            ], root)
            if run is None or run.returncode not in (0, 1):
                result.findings.append(Finding(
                    "npm-audit", "warning", "npm audit execution error",
                    "npm audit could not complete; diagnostic output was withheld.",
                ))
                result.checks["npm-audit"] = "error"
            else:
                parsed = _parse_npm_audit(run.stdout)
                result.findings.extend(parsed)
                invalid_report = bool(parsed) and parsed[0].title in {
                    "Could not parse npm audit output", "Invalid npm audit report"
                }
                result.checks["npm-audit"] = "error" if invalid_report else "completed"


    if checks.get("osv_scanner", True):
        report_progress("OSV vulnerability analysis")
        executable = shutil.which("osv-scanner")
        if not executable:
            result.checks["osv-scanner"] = "skipped: executable not installed"
        else:
            try:
                run = _run([
                    executable, "scan", "source", "--format", "json", "--recursive", str(root)
                ], root)
            except (OSError, subprocess.TimeoutExpired):
                result.findings.append(Finding(
                    "osv-scanner", "warning", "OSV-Scanner execution error",
                    "OSV-Scanner could not complete within the execution boundary; diagnostic output was withheld.",
                ))
                result.checks["osv-scanner"] = "error"
            else:
                if run.returncode == 128:
                    result.checks["osv-scanner"] = "skipped: no supported packages found"
                elif run.returncode not in (0, 1):
                    result.findings.append(Finding(
                        "osv-scanner", "warning", "OSV-Scanner execution error",
                        "OSV-Scanner did not complete successfully; diagnostic output was withheld.",
                    ))
                    result.checks["osv-scanner"] = "error"
                else:
                    try:
                        osv_findings = parse_osv_report(run.stdout, root)
                    except (TypeError, ValueError):
                        result.findings.append(Finding(
                            "osv-scanner", "warning", "Invalid OSV-Scanner report",
                            "OSV-Scanner returned an invalid or incomplete JSON report; results cannot be trusted.",
                        ))
                        result.checks["osv-scanner"] = "error"
                    else:
                        result.findings.extend(osv_findings)
                        inconsistent = (run.returncode == 1 and not osv_findings) or (
                            run.returncode == 0 and bool(osv_findings)
                        )
                        result.checks["osv-scanner"] = "error" if inconsistent else "completed"

    if image_references and checks.get("trivy_image", True):
        report_progress("Container image vulnerability analysis")
        executable = shutil.which("trivy")
        if not executable:
            result.checks["trivy-image"] = "skipped: Trivy executable not installed"
        else:
            image_errors = 0
            for image in image_references:
                try:
                    run = _run([
                        executable, "image", "--scanners", "vuln",
                        "--format", "json", "--quiet", image,
                    ], root)
                except (OSError, subprocess.TimeoutExpired):
                    image_errors += 1
                    result.findings.append(Finding(
                        "trivy-image", "warning", "Trivy image scan failed",
                        "Trivy could not complete the requested image scan; diagnostic output was withheld.",
                        rule_id=f"trivy/execution-error/{image}",
                    ))
                    continue
                if run.returncode != 0:
                    image_errors += 1
                    result.findings.append(Finding(
                        "trivy-image", "warning", "Trivy image scan failed",
                        "Trivy could not complete the requested image scan; diagnostic output was withheld.",
                        rule_id=f"trivy/execution-error/{image}",
                    ))
                    continue
                parsed = parse_trivy_report(run.stdout, image)
                result.findings.extend(parsed)
                if parsed and parsed[0].title in {
                    "Could not parse Trivy report", "Invalid Trivy report"
                }:
                    image_errors += 1
            result.checks["trivy-image"] = "error" if image_errors else "completed"
    elif image_references:
        result.checks["trivy-image"] = "skipped: disabled in configuration"
    else:
        result.checks["trivy-image"] = "not requested"

    report_progress("Finalizing findings and risk correlations")
    add_remediation_guidance(result)
    apply_suppressions(result, config.get("suppressions", []))
    result.deduplicate_findings()
    return result

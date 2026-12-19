import json
import subprocess
from pathlib import Path

import pytest

from reposentinel import scanner
from reposentinel.scanner import (
    _load_gitleaks_report,
    _parse_gitleaks,
    _parse_npm_audit,
    _parse_pip_audit,
    _parse_semgrep,
    scan,
)


def _write_workflow(tmp_path: Path, content: str) -> None:
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "ci.yml").write_text(content, encoding="utf-8")


def test_local_only_reports_missing_workflows(tmp_path: Path):
    result = scan(tmp_path, local_only=True)
    assert result.checks["local-policy"] == "completed"
    assert any(item.title == "No GitHub Actions workflows" for item in result.findings)


def test_explicit_permissions_pass(tmp_path: Path):
    _write_workflow(tmp_path, "name: CI\npermissions:\n  contents: read\n")
    result = scan(tmp_path, local_only=True)
    assert not any(item.title == "Missing explicit workflow permissions" for item in result.findings)


def test_write_all_permissions_flagged(tmp_path: Path):
    _write_workflow(tmp_path, "permissions: write-all\n")
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Workflow grants write-all permissions" for item in result.findings)


def test_comment_does_not_satisfy_permissions_policy(tmp_path: Path):
    _write_workflow(tmp_path, "# permissions: write-all\nname: CI\njobs: {}\n")
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Missing explicit workflow permissions" for item in result.findings)
    assert not any(item.title == "Workflow grants write-all permissions" for item in result.findings)


def test_nested_job_permissions_do_not_satisfy_top_level_policy(tmp_path: Path):
    _write_workflow(
        tmp_path,
        "name: CI\njobs:\n  build:\n    permissions:\n      contents: read\n",
    )
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Missing explicit workflow permissions" for item in result.findings)


def test_yaml_syntax_error_is_reported_with_line(tmp_path: Path):
    _write_workflow(tmp_path, "name: CI\npermissions: [contents: read\n")
    result = scan(tmp_path, local_only=True)
    finding = next(item for item in result.findings if item.title == "Invalid workflow YAML")
    assert finding.line is not None
    assert finding.severity == "high"


def test_invalid_permissions_scalar_is_reported(tmp_path: Path):
    _write_workflow(tmp_path, "permissions: dangerous\n")
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Invalid workflow permissions value" for item in result.findings)


def test_gitleaks_parser_never_exposes_secret_material():
    secret = "example-secret-value-DO-NOT-LEAK"
    report = '[{"RuleID":"generic-api-key","Description":"API key","File":"app.py",' \
             '"StartLine":12,"Secret":"' + secret + '","Match":"token="}]'
    findings = _parse_gitleaks(report)
    assert len(findings) == 1
    assert findings[0].path == "app.py"
    assert findings[0].line == 12
    assert secret not in findings[0].message
    assert "token=" not in findings[0].message


def test_gitleaks_parser_normalizes_absolute_paths_to_repository_relative(tmp_path: Path):
    root = tmp_path / "repository"
    root.mkdir()
    report = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "API key",
        "File": str(root / "src" / "app.py"),
        "StartLine": 7,
        "Secret": "never-copy-this-secret",
    }])

    findings = _parse_gitleaks(report, root)

    assert len(findings) == 1
    assert findings[0].path == "src/app.py"
    assert "never-copy-this-secret" not in findings[0].message


def test_gitleaks_parser_handles_invalid_json():
    findings = _parse_gitleaks("{")
    assert len(findings) == 1
    assert findings[0].severity == "warning"


def test_pip_audit_parser_emits_one_finding_per_vulnerability():
    payload = {
        "dependencies": [{
            "name": "demo-package",
            "version": "1.0",
            "vulns": [
                {"id": "PYSEC-2025-1", "aliases": ["CVE-2025-1234"], "fix_versions": ["1.2"]},
                {"id": "GHSA-abcd-1234-efgh", "aliases": [], "fix_versions": []},
            ],
        }]
    }
    findings = _parse_pip_audit(subprocess.CompletedProcess([], 1, json.dumps(payload), ""))
    assert len(findings) == 2
    assert "demo-package" in findings[0].title
    assert findings[0].severity == "warning"
    assert "CVE-2025-1234" in findings[0].message
    assert "1.2" in findings[0].message


def test_pip_audit_parser_handles_invalid_json():
    findings = _parse_pip_audit(subprocess.CompletedProcess([], 0, "{", ""))
    assert len(findings) == 1
    assert findings[0].severity == "warning"


def test_duplicate_top_level_permissions_keys_are_rejected(tmp_path: Path):
    _write_workflow(
        tmp_path,
        "name: CI\npermissions:\n  contents: read\npermissions: write-all\n",
    )
    result = scan(tmp_path, local_only=True)
    finding = next(item for item in result.findings if item.title == "Invalid workflow YAML")
    assert finding.severity == "high"
    assert finding.rule_id == "workflow/invalid-yaml"


def test_semgrep_parser_rejects_unexpected_json_shape():
    findings = _parse_semgrep(subprocess.CompletedProcess([], 0, "[]", ""))
    assert len(findings) == 1
    assert findings[0].title == "Invalid Semgrep report"


def test_semgrep_severity_is_normalized_for_repo_sentinel():
    import json

    payload = {"results": [{"extra": {"severity": "ERROR", "message": "Unsafe call"}, "path": "app.py", "start": {"line": 3}, "check_id": "python.test"}]}
    findings = _parse_semgrep(subprocess.CompletedProcess([], 1, json.dumps(payload), ""))
    assert findings[0].severity == "high"
    assert findings[0].line == 3


def test_semgrep_parser_normalizes_absolute_paths_to_repository_relative(tmp_path: Path):
    root = tmp_path / "repository"
    root.mkdir()
    payload = {
        "results": [{
            "extra": {"severity": "ERROR", "message": "Unsafe call"},
            "path": str(root / "src" / "app.ts"),
            "start": {"line": 9},
            "check_id": "javascript.test",
        }]
    }
    findings = _parse_semgrep(subprocess.CompletedProcess(
        [], 1, json.dumps(payload), ""
    ), root)

    assert len(findings) == 1
    assert findings[0].path == "src/app.ts"
    assert findings[0].line == 9


def test_git_history_secret_scan_runs_for_git_repositories(tmp_path: Path, monkeypatch):
    def fake_which(name):
        return f"/fake/{name}" if name in {"git", "gitleaks"} else None

    def fake_run(command, cwd):
        if command[1] == "-C":
            output = "false\n" if command[-1] == "--is-shallow-repository" else "true\n"
            return subprocess.CompletedProcess(command, 0, output, "")
        if command[1] in {"dir", "git"}:
            assert command[-1] == str(cwd)
            report_path = Path(command[command.index("--report-path") + 1])
            report_path.write_text("[]", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(scanner.shutil, "which", fake_which)
    monkeypatch.setattr(scanner, "_run", fake_run)
    result = scan(tmp_path)
    assert result.checks["gitleaks"] == "completed"
    assert result.checks["gitleaks-history"] == "completed"

def test_npm_audit_parser_normalizes_package_advisories():
    import json

    payload = {
        "vulnerabilities": {
            "demo-package": {
                "severity": "high",
                "range": "<2.0.0",
                "via": [{"source": 1234, "title": "Prototype pollution"}],
                "fixAvailable": True,
            }
        }
    }
    findings = _parse_npm_audit(json.dumps(payload))
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "Prototype pollution" in findings[0].message
    assert "Fix available: available" in findings[0].message


def test_npm_audit_parser_handles_invalid_json():
    findings = _parse_npm_audit("{")
    assert len(findings) == 1
    assert findings[0].severity == "warning"

def test_scan_invokes_npm_audit_for_package_lock(tmp_path: Path, monkeypatch):
    import json

    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    payload = {"vulnerabilities": {"demo": {"severity": "moderate", "via": [], "range": "*"}}}

    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/fake/npm" if name == "npm" else None)

    def fake_run(command, cwd):
        assert command[1] == "audit"
        return subprocess.CompletedProcess(command, 1, json.dumps(payload), "")

    monkeypatch.setattr(scanner, "_run", fake_run)
    result = scan(tmp_path)
    assert result.checks["npm-audit"] == "completed"
    assert any(item.check == "npm-audit" for item in result.findings)


def test_job_level_write_all_permissions_are_flagged(tmp_path: Path):
    _write_workflow(
        tmp_path,
        "name: CI\njobs:\n  build:\n    permissions: write-all\n",
    )
    result = scan(tmp_path, local_only=True)
    assert any("Job build grants write-all" in item.title for item in result.findings)


def test_invalid_permission_scope_value_is_flagged(tmp_path: Path):
    _write_workflow(tmp_path, "permissions:\n  contents: admin\n")
    result = scan(tmp_path, local_only=True)
    assert any("Invalid permission level for contents" in item.title for item in result.findings)


def test_dockerfile_policy_checks_user_in_final_build_stage(tmp_path: Path):
    (tmp_path / "Dockerfile.multistage").write_text(
        """
FROM python:3.12 AS builder
USER app
RUN python -m compileall /src
FROM python:3.12-slim AS runtime
COPY --from=builder /app /app
CMD ["python", "-m", "app"]
""",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile.secure").write_text(
        """
FROM python:3.12 AS builder
RUN python -m compileall /src
FROM python:3.12-slim AS runtime
COPY --from=builder /app /app
USER 10001
CMD ["python", "-m", "app"]
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    missing_user = [
        item for item in result.findings
        if item.rule_id == "dockerfile/missing-user"
    ]
    assert len(missing_user) == 1
    assert missing_user[0].path.endswith("Dockerfile.multistage")
    assert missing_user[0].title == "Final Dockerfile stage has no USER instruction"


def test_dockerfile_policy_warns_on_mutable_base_image_tags(tmp_path: Path):
    (tmp_path / "Dockerfile.mutable").write_text(
        """
FROM python:3.12 AS build
FROM ghcr.io/example/runtime:2.4
FROM python:3.12@sha256:abcdef
FROM ${BASE_IMAGE}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    mutable = [
        item for item in result.findings
        if item.rule_id == "dockerfile/mutable-base-image"
    ]
    assert len(mutable) == 2
    assert all(item.severity == "warning" for item in mutable)


def test_dockerfile_policy_reports_root_latest_and_remote_add(tmp_path: Path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM python:latest\nUSER root\nADD https://example.com/app.tar.gz /tmp/app.tar.gz\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "dockerfile/unpinned-base-image" in rule_ids
    assert "dockerfile/user-root" in rule_ids
    assert "dockerfile/remote-add" in rule_ids


def test_kubernetes_policy_detects_windows_host_process(tmp_path: Path):
    (tmp_path / "k8s_windows_host_process.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: windows-host-process
spec:
  securityContext:
    windowsOptions:
      hostProcess: true
  containers:
    - name: agent
      image: example/agent:1.0
---
apiVersion: v1
kind: Pod
metadata:
  name: regular-windows-pod
spec:
  containers:
    - name: app
      image: example/app:1.0
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/windows-host-process/windows-host-process/agent" in rule_ids
    assert not any(
        rule_id is not None
        and rule_id.startswith("kubernetes/windows-host-process/regular-windows-pod/")
        for rule_id in rule_ids
    )


def test_kubernetes_policy_detects_unconfined_seccomp_and_unmasked_proc(tmp_path: Path):
    (tmp_path / "k8s_runtime_profiles.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: weak-runtime-profile
spec:
  securityContext:
    seccompProfile:
      type: Unconfined
  containers:
    - name: app
      image: example/app:1.0
      securityContext:
        procMount: Unmasked
    - name: hardened
      image: example/worker:1.0
      securityContext:
        seccompProfile:
          type: RuntimeDefault
        procMount: Default
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/seccomp-unconfined/weak-runtime-profile/app" in rule_ids
    assert "kubernetes/seccomp-unconfined/weak-runtime-profile/hardened" not in rule_ids
    assert "kubernetes/proc-mount-unmasked/weak-runtime-profile/app" in rule_ids
    assert "kubernetes/proc-mount-unmasked/weak-runtime-profile/hardened" not in rule_ids


def test_kubernetes_policy_detects_all_linux_capabilities(tmp_path: Path):
    (tmp_path / "k8s_capabilities.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: excessive-capabilities
spec:
  containers:
    - name: app
      image: example/app:1.0
      securityContext:
        capabilities:
          add:
            - ALL
    - name: restricted
      image: example/worker:1.0
      securityContext:
        capabilities:
          add:
            - NET_BIND_SERVICE
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/all-capabilities/excessive-capabilities/app" in rule_ids
    assert "kubernetes/all-capabilities/excessive-capabilities/restricted" not in rule_ids



def test_kubernetes_policy_detects_host_pid_and_ipc_namespace_sharing(tmp_path: Path):
    (tmp_path / "k8s_host_namespaces.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: host-pid-pod
spec:
  hostPID: true
  containers:
    - name: app
      image: example/app:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: host-ipc-deployment
spec:
  replicas: 1
  selector:
    matchLabels:
      app: demo
  template:
    metadata:
      labels:
        app: demo
    spec:
      hostIPC: true
      containers:
        - name: app
          image: example/app:1.0
---
apiVersion: v1
kind: Pod
metadata:
  name: isolated-pod
spec:
  hostPID: false
  hostIPC: false
  containers:
    - name: app
      image: example/app:1.0
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    namespace_findings = [
        item for item in result.findings
        if item.rule_id in {
            "kubernetes/host-namespace/host-pid-pod",
            "kubernetes/host-namespace/host-ipc-deployment",
        }
    ]
    assert len(namespace_findings) == 2
    assert not any(
        item.rule_id == "kubernetes/host-namespace/isolated-pod"
        for item in result.findings
    )


def test_kubernetes_policy_detects_host_network_and_host_path_volumes(tmp_path: Path):
    (tmp_path / "k8s_host_access.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: host-access-pod
spec:
  hostNetwork: true
  volumes:
    - name: node-config
      hostPath:
        path: /etc
  containers:
    - name: app
      image: example/app:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: isolated-deployment
spec:
  selector:
    matchLabels:
      app: isolated
  template:
    metadata:
      labels:
        app: isolated
    spec:
      hostNetwork: false
      volumes:
        - name: app-data
          emptyDir: {}
      containers:
        - name: app
          image: example/app:1.0
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/host-network/host-access-pod" in rule_ids
    assert "kubernetes/host-path/host-access-pod/node-config" in rule_ids
    assert "kubernetes/host-network/isolated-deployment" not in rule_ids
    assert not any(
        rule_id is not None
        and rule_id.startswith("kubernetes/host-path/isolated-deployment/")
        for rule_id in rule_ids
    )


def test_kubernetes_policy_detects_effective_root_user_and_respects_container_override(tmp_path: Path):
    (tmp_path / "k8s_run_as_user.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: pod-root-user
spec:
  securityContext:
    runAsUser: 0
  containers:
    - name: inherited-root
      image: example/app:1.0
    - name: non-root-override
      image: example/app:1.0
      securityContext:
        runAsUser: 10001
---
apiVersion: v1
kind: Pod
metadata:
  name: explicit-non-root
spec:
  securityContext:
    runAsUser: 10001
  containers:
    - name: app
      image: example/app:1.0
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/run-as-root/pod-root-user/inherited-root" in rule_ids
    assert "kubernetes/run-as-root/pod-root-user/non-root-override" not in rule_ids
    assert "kubernetes/run-as-root/explicit-non-root/app" not in rule_ids

def test_kubernetes_policy_reports_host_and_privileged_container_risks(tmp_path: Path):
    manifest_dir = tmp_path / "k8s"
    manifest_dir.mkdir()
    (manifest_dir / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: risky-pod\nspec:\n"
        "  hostNetwork: true\n  volumes:\n    - name: host\n      hostPath:\n        path: /etc\n"
        "  containers:\n    - name: app\n      image: example/app:1.0\n"
        "      securityContext:\n        privileged: true\n        allowPrivilegeEscalation: true\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "kubernetes/host-network/risky-pod" in rule_ids
    assert "kubernetes/host-path/risky-pod/host" in rule_ids
    assert "kubernetes/privileged/risky-pod/app" in rule_ids
    assert "kubernetes/privilege-escalation/risky-pod/app" in rule_ids
    assert "kubernetes/read-only-root-filesystem/risky-pod/app" in rule_ids


def test_unhashable_yaml_mapping_key_is_reported_not_crashed(tmp_path: Path):
    _write_workflow(tmp_path, "? [unhashable]\n: value\n")
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Invalid workflow YAML" for item in result.findings)


def test_gitleaks_missing_report_is_not_treated_as_clean(tmp_path: Path):
    findings, report_ok = _load_gitleaks_report(tmp_path / "missing.json", "gitleaks")
    assert not report_ok
    assert findings[0].title == "Gitleaks report unavailable"


def test_gitleaks_malformed_report_sets_error_status(tmp_path: Path):
    report = tmp_path / "report.json"
    report.write_text("{", encoding="utf-8")
    findings, report_ok = _load_gitleaks_report(report, "gitleaks")
    assert not report_ok
    assert findings[0].title == "Could not parse Gitleaks report"


def test_dockerfile_policy_detects_root_uid_and_inline_comment(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\nUSER 0:root # privileged identity\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    assert any(item.rule_id == "dockerfile/user-root" for item in result.findings)


def test_shallow_git_history_is_reported_as_partial(tmp_path: Path, monkeypatch):
    def fake_which(name):
        return f"/fake/{name}" if name in {"git", "gitleaks"} else None

    def fake_run(command, cwd):
        if command[1] == "-C":
            output = "true\n"
            return subprocess.CompletedProcess(command, 0, output, "")
        if command[1] in {"dir", "git"}:
            report_path = Path(command[command.index("--report-path") + 1])
            report_path.write_text("[]", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(f"Unexpected command: {command}")

    monkeypatch.setattr(scanner.shutil, "which", fake_which)
    monkeypatch.setattr(scanner, "_run", fake_run)
    result = scan(tmp_path)
    assert result.checks["gitleaks-history"] == "partial: shallow repository"
    assert any(item.title == "Git history is shallow" for item in result.findings)


def test_terraform_policy_detects_public_ssh_s3_acl_and_wildcard_iam(tmp_path):
    (tmp_path / "main.tf").write_text(
        '''
resource "aws_security_group" "public_ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket_acl" "public_bucket" {
  acl = "public-read"
}
resource "aws_iam_policy" "admin" {
  policy = {
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  }
}
''',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/aws-public-ingress/public_ssh/0" in rule_ids
    assert "terraform/s3-public-acl/public_bucket" in rule_ids
    assert "terraform/aws-iam-wildcard/admin/0" in rule_ids


def test_terraform_policy_reports_invalid_hcl(tmp_path):
    (tmp_path / "broken.tf").write_text('resource "aws_s3_bucket" {', encoding="utf-8")
    result = scan(tmp_path, local_only=True)
    assert any(item.rule_id == "terraform/invalid-hcl" for item in result.findings)


def test_terraform_policy_detects_public_database_and_unencrypted_storage(tmp_path):
    (tmp_path / "storage.tf").write_text(
        '''
resource "aws_s3_bucket_public_access_block" "weak" {
  bucket                  = "example"
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}
resource "aws_db_instance" "public_db" {
  publicly_accessible = true
  storage_encrypted   = false
}
resource "aws_ebs_volume" "plain" {
  encrypted = false
}
''',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/aws-s3-public-access-block/weak" in rule_ids
    assert "terraform/aws-rds-public/public_db" in rule_ids
    assert "terraform/aws-rds-unencrypted/public_db" in rule_ids
    assert "terraform/aws-ebs-unencrypted/plain" in rule_ids


def test_terraform_policy_detects_azure_storage_and_network_exposure(tmp_path):
    (tmp_path / "azure.tf").write_text(
        '''
resource "azurerm_storage_account" "weak" {
  https_traffic_only_enabled       = false
  allow_nested_items_to_be_public  = true
  min_tls_version                  = "TLS1_0"
}
resource "azurerm_network_security_rule" "ssh" {
  direction                 = "Inbound"
  access                    = "Allow"
  source_address_prefix     = "*"
  destination_port_range    = "22"
}
''',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/azure-storage-hardening/weak" in rule_ids
    assert "terraform/azure-public-ingress/ssh" in rule_ids


def test_terraform_policy_detects_azure_plural_ipv6_public_sources_and_port_ranges(tmp_path):
    (tmp_path / "azure.tf").write_text(
        """
resource "azurerm_network_security_rule" "rdp_ipv6" {
  direction               = "Inbound"
  access                  = "Allow"
  source_address_prefixes = ["::/0", "10.0.0.0/8"]
  destination_port_ranges = ["443", "3389"]
}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    assert any(
        item.rule_id == "terraform/azure-public-ingress/rdp_ipv6"
        for item in result.findings
    )


def test_terraform_policy_detects_sensitive_ports_inside_azure_and_gcp_ranges(tmp_path):
    (tmp_path / "firewalls.tf").write_text(
        """
resource "azurerm_network_security_rule" "ssh_range" {
  direction               = "Inbound"
  access                  = "Allow"
  source_address_prefix   = "Internet"
  destination_port_ranges = ["20-25"]
}
resource "azurerm_network_security_rule" "web_only" {
  direction               = "Inbound"
  access                  = "Allow"
  source_address_prefix   = "*"
  destination_port_ranges = ["80", "443"]
}
resource "google_compute_firewall" "rdp_range" {
  source_ranges = ["::/0"]
  allow {
    protocol = "tcp"
    ports    = ["3380-3390"]
  }
}
resource "google_compute_firewall" "web_only" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/azure-public-ingress/ssh_range" in rule_ids
    assert "terraform/gcp-public-ingress/rdp_range/0" in rule_ids
    assert "terraform/azure-public-ingress/web_only" not in rule_ids
    assert "terraform/gcp-public-ingress/web_only/0" not in rule_ids


def test_terraform_policy_detects_permissive_azure_storage_network_defaults(tmp_path):
    (tmp_path / "storage_network.tf").write_text(
        """
resource "azurerm_storage_account" "open_storage" {
  name                     = "openstorage"
  https_traffic_only_enabled = true
  network_rules {
    default_action = "Allow"
  }
}
resource "azurerm_storage_account" "restricted_storage" {
  name                     = "restrictedstorage"
  https_traffic_only_enabled = true
  network_rules {
    default_action = "Deny"
    ip_rules       = ["192.0.2.0"]
  }
}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/azure-storage-network-default-allow/open_storage" in rule_ids
    assert "terraform/azure-storage-network-default-allow/restricted_storage" not in rule_ids


def test_terraform_policy_detects_permissive_azure_resource_network_access(tmp_path):
    (tmp_path / "azure_network.tf").write_text(
        """
resource "azurerm_key_vault" "open_vault" {
  name                       = "open-vault"
  public_network_access_enabled = true
  network_acls {
    default_action = "Allow"
  }
}
resource "azurerm_mssql_server" "open_sql" {
  name                         = "open-sql"
  public_network_access_enabled = true
}
resource "azurerm_key_vault" "private_vault" {
  name                       = "private-vault"
  public_network_access_enabled = false
  network_acls {
    default_action = "Deny"
  }
}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/azure-public-network-access/open_vault" in rule_ids
    assert "terraform/azure-public-network-access/open_sql" in rule_ids
    assert "terraform/azure-public-network-access/private_vault" not in rule_ids


def test_terraform_policy_detects_unrestricted_aws_iam_role_trust(tmp_path):
    import json

    open_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "sts:AssumeRole",
        }],
    })
    conditional_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": "expected"}},
        }],
    })
    scoped_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    (tmp_path / "iam_roles.tf").write_text(
        "resource \"aws_iam_role\" \"open_role\" {\n"
        f"  assume_role_policy = {json.dumps(open_trust)}\n"
        "}\n"
        "resource \"aws_iam_role\" \"conditional_role\" {\n"
        f"  assume_role_policy = {json.dumps(conditional_trust)}\n"
        "}\n"
        "resource \"aws_iam_role\" \"scoped_role\" {\n"
        f"  assume_role_policy = {json.dumps(scoped_trust)}\n"
        "}\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/aws-iam-role-wildcard-trust/open_role/0" in rule_ids
    assert "terraform/aws-iam-role-wildcard-trust/conditional_role/0" not in rule_ids
    assert "terraform/aws-iam-role-wildcard-trust/scoped_role/0" not in rule_ids


def test_terraform_policy_detects_public_static_s3_bucket_policies(tmp_path):
    import json

    public_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::public-assets/*",
        }],
    })
    conditional_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::restricted-assets/*",
            "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
        }],
    })
    private_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::private-assets/*",
        }],
    })
    (tmp_path / "s3.tf").write_text(
        "resource \"aws_s3_bucket_policy\" \"public_assets\" {\n"
        f"  policy = {json.dumps(public_policy)}\n"
        "}\n"
        "resource \"aws_s3_bucket_policy\" \"conditional_assets\" {\n"
        f"  policy = {json.dumps(conditional_policy)}\n"
        "}\n"
        "resource \"aws_s3_bucket_policy\" \"private_assets\" {\n"
        f"  policy = {json.dumps(private_policy)}\n"
        "}\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/aws-s3-public-policy/public_assets/0" in rule_ids
    assert "terraform/aws-s3-public-policy/conditional_assets/0" not in rule_ids
    assert "terraform/aws-s3-public-policy/private_assets/0" not in rule_ids


def test_terraform_policy_detects_public_google_storage_iam_grants(tmp_path):
    (tmp_path / "gcs.tf").write_text(
        """
resource "google_storage_bucket_iam_member" "public_reader" {
  bucket = "assets"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
resource "google_storage_bucket_iam_binding" "public_admin" {
  bucket  = "uploads"
  role    = "roles/storage.objectAdmin"
  members = ["allAuthenticatedUsers"]
}
resource "google_storage_bucket_iam_member" "private_reader" {
  bucket = "private"
  role   = "roles/storage.objectViewer"
  member = "user:security@example.test"
}
""",
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/gcp-storage-public-iam/public_reader" in rule_ids
    assert "terraform/gcp-storage-public-iam/public_admin" in rule_ids
    assert "terraform/gcp-storage-public-iam/private_reader" not in rule_ids


def test_terraform_policy_detects_unrestricted_gcp_cloud_sql_networks(tmp_path):
    (tmp_path / "cloud_sql.tf").write_text(
        '''
resource "google_sql_database_instance" "public_ipv4" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "all-ipv4"
        value = "0.0.0.0/0"
      }
    }
  }
}
resource "google_sql_database_instance" "public_ipv6" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "all-ipv6"
        value = "::/0"
      }
    }
  }
}
resource "google_sql_database_instance" "restricted" {
  settings {
    ip_configuration {
      ipv4_enabled = true
      authorized_networks {
        name  = "office"
        value = "192.0.2.0/24"
      }
    }
  }
}
''',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}
    assert "terraform/gcp-sql-public-network/public_ipv4" in rule_ids
    assert "terraform/gcp-sql-public-network/public_ipv6" in rule_ids
    assert "terraform/gcp-sql-public-network/restricted" not in rule_ids


def test_terraform_policy_detects_public_gcp_ssh_firewall(tmp_path):
    (tmp_path / "gcp.tf").write_text(
        '''
resource "google_compute_firewall" "ssh" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
''',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    assert any(
        item.rule_id == "terraform/gcp-public-ingress/ssh/0"
        for item in result.findings
    )


def test_scan_applies_exact_expiring_suppression_from_toml(tmp_path):
    _write_workflow(tmp_path, "name: CI\n")
    initial = scan(tmp_path, local_only=True)
    finding = next(item for item in initial.findings if item.rule_id == "workflow/missing-permissions")
    (tmp_path / ".reposentinel.toml").write_text(
        "[[suppressions]]\n"
        f'fingerprint = "{finding.fingerprint}"\n'
        'reason = "Temporary approved exception."\n'
        'expires = "2027-01-31"\n',
        encoding="utf-8",
    )
    suppressed = scan(tmp_path, local_only=True)
    match = next(item for item in suppressed.findings if item.rule_id == "workflow/missing-permissions")
    assert match.suppressed is True
    assert match.suppression_reason == "Temporary approved exception."
    assert suppressed.has_findings is False


def test_strict_profile_elevates_missing_workflow_permissions(tmp_path):
    _write_workflow(tmp_path, "name: CI\n")
    balanced = scan(tmp_path, local_only=True, profile="balanced")
    strict = scan(tmp_path, local_only=True, profile="strict")
    balanced_finding = next(item for item in balanced.findings if item.rule_id == "workflow/missing-permissions")
    strict_finding = next(item for item in strict.findings if item.rule_id == "workflow/missing-permissions")
    assert balanced_finding.severity == "warning"
    assert strict_finding.severity == "high"


def test_strict_profile_elevates_missing_docker_user(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
    balanced = scan(tmp_path, local_only=True, profile="balanced")
    strict = scan(tmp_path, local_only=True, profile="strict")
    balanced_finding = next(item for item in balanced.findings if item.rule_id == "dockerfile/missing-user")
    strict_finding = next(item for item in strict.findings if item.rule_id == "dockerfile/missing-user")
    assert balanced_finding.severity == "info"
    assert strict_finding.severity == "warning"

def test_workflow_policy_flags_mutable_action_refs_but_allows_sha_pins_and_local_actions(tmp_path):
    sha = "a" * 40
    _write_workflow(
        tmp_path,
        "name: CI\npermissions:\n  contents: read\njobs:\n"
        "  build:\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        f"      - uses: actions/setup-python@{sha}\n"
        "      - uses: ./.github/actions/local\n"
        "      - uses: org/deploy@${{ github.sha }}\n",
    )
    result = scan(tmp_path, local_only=True)
    findings = [
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith("workflow/unpinned-action/")
    ]
    assert len(findings) == 2
    assert all(item.severity == "warning" for item in findings)


def test_strict_profile_elevates_unpinned_workflow_actions(tmp_path):
    _write_workflow(
        tmp_path,
        "name: CI\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    result = scan(tmp_path, local_only=True, profile="strict")
    finding = next(
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith("workflow/unpinned-action/")
    )
    assert finding.severity == "high"


def test_project_github_workflows_pin_all_external_actions(tmp_path):
    import re

    import yaml

    repository = Path(__file__).resolve().parents[1]
    workflows = repository / ".github" / "workflows"
    for workflow in workflows.glob("*.y*ml"):
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        for action in scanner._workflow_action_references(document):
            if action.startswith(("./", "docker://")):
                continue
            reference = action.rsplit("@", 1)[1] if "@" in action else ""
            assert re.fullmatch(r"[0-9a-fA-F]{40}", reference), action

def test_security_workflow_schedules_scans_and_isolates_sarif_write_permission():
    import yaml

    repository = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load(
        (repository / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    )
    triggers = workflow.get("on", workflow.get(True, {}))
    assert triggers["schedule"][0]["cron"] == "17 3 * * 1"
    jobs = workflow["jobs"]
    assert jobs["scan"]["permissions"] == {"contents": "read"}
    assert jobs["upload-sarif"]["permissions"] == {"security-events": "write"}
    assert any(
        step.get("name") == "Generate RepoSentinel SARIF"
        and "reposentinel.sarif" in step.get("run", "")
        for step in jobs["scan"]["steps"]
    )
    assert any(step.get("name") == "Upload RepoSentinel SARIF" for step in jobs["upload-sarif"]["steps"])


def test_dependabot_updates_python_and_github_actions_weekly():
    import yaml

    repository = Path(__file__).resolve().parents[1]
    config = yaml.safe_load(
        (repository / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    )
    ecosystems = {item["package-ecosystem"] for item in config["updates"]}
    assert ecosystems == {"pip", "github-actions"}
    assert all(item["schedule"]["interval"] == "weekly" for item in config["updates"])
    assert all(item["open-pull-requests-limit"] <= 5 for item in config["updates"])


def test_npm_lockfile_policy_detects_manifest_mismatch(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"left-pad": "^1.3.0"}}), encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"dependencies": {"left-pad": "^1.2.0"}}},
        }),
        encoding="utf-8",
    )
    findings = scanner._npm_lockfile_policy(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "npm/lockfile-out-of-sync/dependencies/left-pad"


def test_npm_lockfile_policy_rejects_http_resolved_dependency(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {},
                "node_modules/example": {
                    "version": "1.0.0",
                    "resolved": "http://registry.example.test/example/-/example-1.0.0.tgz",
                },
            },
        }),
        encoding="utf-8",
    )
    findings = scanner._npm_lockfile_policy(tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].rule_id.startswith("npm/insecure-resolved-url/")


def test_npm_lockfile_policy_accepts_matching_manifest_and_https_sources(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"example": "^1.0.0"}}), encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"example": "^1.0.0"}},
                "node_modules/example": {
                    "version": "1.0.2",
                    "resolved": "https://registry.npmjs.org/example/-/example-1.0.2.tgz",
                    "integrity": "sha512-example",
                },
            },
        }),
        encoding="utf-8",
    )
    assert scanner._npm_lockfile_policy(tmp_path) == []


def test_kubernetes_policy_detects_explicit_service_account_token_automount(tmp_path):
    (tmp_path / "k8s_service_account_token.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: token-mounted-pod
spec:
  automountServiceAccountToken: true
  containers:
    - name: app
      image: example/app:1.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: token-disabled-deployment
spec:
  selector:
    matchLabels:
      app: token-disabled
  template:
    metadata:
      labels:
        app: token-disabled
    spec:
      automountServiceAccountToken: false
      containers:
        - name: app
          image: example/app:1.0
---
apiVersion: v1
kind: Pod
metadata:
  name: token-default-pod
spec:
  containers:
    - name: app
      image: example/app:1.0
""",
        encoding="utf-8",
    )

    result = scan(tmp_path, local_only=True)
    token_findings = [
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith(
            "kubernetes/service-account-token-automount/"
        )
    ]

    assert len(token_findings) == 1
    assert token_findings[0].severity == "warning"
    assert token_findings[0].rule_id == (
        "kubernetes/service-account-token-automount/token-mounted-pod"
    )


def test_kubernetes_policy_detects_host_port_but_not_container_port_alone(tmp_path: Path):
    (tmp_path / "k8s_host_ports.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: node-published
spec:
  containers:
    - name: web
      image: example/web:1.0
      ports:
        - containerPort: 8080
          hostPort: 18080
          protocol: TCP
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cluster-only
spec:
  selector:
    matchLabels:
      app: cluster-only
  template:
    metadata:
      labels:
        app: cluster-only
    spec:
      containers:
        - name: web
          image: example/web:1.0
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Pod
metadata:
  name: invalid-host-port
spec:
  containers:
    - name: web
      image: example/web:1.0
      ports:
        - containerPort: 8080
          hostPort: 70000
""",
        encoding="utf-8",
    )

    result = scan(tmp_path, local_only=True)
    host_port_findings = [
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith("kubernetes/host-port/")
    ]

    assert len(host_port_findings) == 1
    assert host_port_findings[0].rule_id == (
        "kubernetes/host-port/node-published/web/18080"
    )
    assert host_port_findings[0].severity == "warning"


def test_terraform_gcp_firewall_ignores_egress_and_disabled_rules(tmp_path: Path):
    (tmp_path / "gcp_firewalls.tf").write_text(
        """
resource "google_compute_firewall" "public_ingress" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["22"]
  }
}
resource "google_compute_firewall" "public_egress" {
  direction = "EGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["22"]
  }
}
resource "google_compute_firewall" "disabled_ingress" {
  direction = "INGRESS"
  disabled = true
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["22"]
  }
}
""",
        encoding="utf-8",
    )

    result = scan(tmp_path, local_only=True)
    rule_ids = {item.rule_id for item in result.findings}

    assert "terraform/gcp-public-ingress/public_ingress/0" in rule_ids
    assert "terraform/gcp-public-ingress/public_egress/0" not in rule_ids
    assert "terraform/gcp-public-ingress/disabled_ingress/0" not in rule_ids


def test_kubernetes_policy_detects_explicit_shared_process_namespace(tmp_path: Path):
    (tmp_path / "k8s_shared_process_namespace.yaml").write_text(
        """
apiVersion: v1
kind: Pod
metadata:
  name: shared-processes
spec:
  shareProcessNamespace: true
  containers:
    - name: app
      image: example/app:1.0
---
apiVersion: v1
kind: Pod
metadata:
  name: isolated-processes
spec:
  shareProcessNamespace: false
  containers:
    - name: app
      image: example/app:1.0
---
apiVersion: v1
kind: Pod
metadata:
  name: default-processes
spec:
  containers:
    - name: app
      image: example/app:1.0
""",
        encoding="utf-8",
    )

    result = scan(tmp_path, local_only=True)
    findings = [
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith(
            "kubernetes/shared-process-namespace/"
        )
    ]

    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].rule_id == (
        "kubernetes/shared-process-namespace/shared-processes"
    )


def test_terraform_aws_kms_rotation_policy_only_flags_eligible_symmetric_keys(tmp_path: Path):
    (tmp_path / "kms.tf").write_text(
        """
resource "aws_kms_key" "rotation_disabled" {
  description         = "Encryption key"
  enable_key_rotation = false
}
resource "aws_kms_key" "rotation_enabled" {
  enable_key_rotation = true
}
resource "aws_kms_key" "asymmetric_key" {
  key_spec            = "RSA_2048"
  enable_key_rotation = false
}
""",
        encoding="utf-8",
    )

    result = scan(tmp_path, local_only=True)
    findings = [
        item for item in result.findings
        if item.rule_id and item.rule_id.startswith(
            "terraform/aws-kms-key-rotation-disabled/"
        )
    ]

    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert findings[0].rule_id == (
        "terraform/aws-kms-key-rotation-disabled/rotation_disabled"
    )

def test_local_only_explicitly_reports_external_engines_as_skipped(tmp_path: Path):
    result = scan(tmp_path, local_only=True)

    for name in (
        "gitleaks",
        "gitleaks-history",
        "semgrep",
        "pip-audit",
        "npm-audit",
        "osv-scanner",
    ):
        assert result.checks[name].startswith("skipped: quick scan mode")
    assert result.checks["trivy-image"] == "not requested"


def test_scan_audits_all_root_requirements_files(tmp_path: Path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest==8.3.4\n", encoding="utf-8")
    audited = []

    def fake_which(name):
        return "/fake/pip-audit" if name == "pip-audit" else None

    def fake_run(command, cwd):
        audited.append(command[2])
        return subprocess.CompletedProcess(command, 0, json.dumps({"dependencies": []}), "")

    monkeypatch.setattr(scanner.shutil, "which", fake_which)
    monkeypatch.setattr(scanner, "_run", fake_run)
    result = scan(tmp_path)

    assert audited == ["requirements-dev.txt", "requirements.txt"]
    assert result.checks["pip-audit"] == "completed"
    assert result.checks["npm-audit"] == "not applicable: no package-lock.json"


def test_scan_reports_dependency_audits_as_not_applicable_without_manifests(tmp_path: Path):
    result = scan(tmp_path)
    assert result.checks["pip-audit"] == "not applicable: no root requirements*.txt files"
    assert result.checks["npm-audit"] == "not applicable: no package-lock.json"

def test_optional_scanner_timeout_is_reported_without_aborting_scan(tmp_path: Path, monkeypatch):
    def fake_which(name):
        return "/fake/semgrep" if name == "semgrep" else None

    def timeout(command, cwd):
        raise subprocess.TimeoutExpired(command, 180)

    monkeypatch.setattr(scanner.shutil, "which", fake_which)
    monkeypatch.setattr(scanner, "_run", timeout)
    result = scan(tmp_path)

    assert result.checks["semgrep"] == "error"
    assert any(item.title == "Semgrep execution error" for item in result.findings)
    assert result.checks["osv-scanner"] == "skipped: executable not installed"




def test_gitleaks_i18n_digest_hint_is_narrow_and_never_suppresses():
    digest = "03a21915504df93cf5dba0636080f62e"
    report = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "packages/i18n/src/i18n.lock",
        "StartLine": 12,
        "Secret": digest,
        "Match": f'"chat.composer.mode.workspace-write": "{digest}",',
    }])

    finding = _parse_gitleaks(report)[0]

    assert finding.triage_classification == "likely-generated-i18n-digest"
    assert finding.suppressed is False
    assert finding.severity == "high"
    assert "no suppression was applied" in finding.triage_note


def test_gitleaks_classifies_redacted_digest_from_source_line(tmp_path: Path):
    digest = "03a21915504df93cf5dba0636080f62e"
    catalog = tmp_path / "packages" / "i18n" / "src" / "i18n.lock"
    catalog.parent.mkdir(parents=True)
    catalog.write_text(
        '{\n  "chat.composer.mode.workspace-write": "' + digest + '",\n}\n',
        encoding="utf-8",
    )
    report = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "packages/i18n/src/i18n.lock",
        "StartLine": 2,
        "Secret": "REDACTED",
        "Match": "REDACTED",
    }])

    finding = _parse_gitleaks(report, tmp_path)[0]

    assert finding.triage_classification == "likely-generated-i18n-digest"
    assert finding.suppressed is False
    assert finding.severity == "high"


def test_gitleaks_history_does_not_use_current_source_line_for_triage(tmp_path: Path):
    digest = "03a21915504df93cf5dba0636080f62e"
    catalog = tmp_path / "packages" / "i18n" / "src" / "i18n.lock"
    catalog.parent.mkdir(parents=True)
    catalog.write_text(
        '{\n  "chat.composer.mode.workspace-write": "' + digest + '",\n}\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "gitleaks-history.json"
    report_path.write_text(json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "packages/i18n/src/i18n.lock",
        "StartLine": 2,
        "Secret": "REDACTED",
        "Match": "REDACTED",
    }]), encoding="utf-8")

    findings, report_ok = scanner._load_gitleaks_report(
        report_path, "gitleaks-history", tmp_path
    )

    assert report_ok is True
    assert findings[0].triage_classification is None


def test_gitleaks_does_not_classify_credential_named_i18n_entries_as_digests():
    digest = "03a21915504df93cf5dba0636080f62e"
    report = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "packages/i18n/src/i18n.lock",
        "StartLine": 13,
        "Secret": digest,
        "Match": f'"api.token.value": "{digest}",',
    }])

    finding = _parse_gitleaks(report)[0]

    assert finding.triage_classification is None
    assert finding.suppressed is False
    assert finding.severity == "high"


def test_gitleaks_does_not_classify_digest_shape_outside_exact_catalog_path():
    digest = "03a21915504df93cf5dba0636080f62e"
    report = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": "config/i18n.lock",
        "StartLine": 13,
        "Secret": digest,
        "Match": f'"chat.composer.mode": "{digest}",',
    }])

    finding = _parse_gitleaks(report)[0]

    assert finding.triage_classification is None
    assert finding.suppressed is False



def test_dockerfile_policy_scans_nested_files_and_prunes_generated_directories(tmp_path: Path):
    nested = tmp_path / "services" / "api"
    nested.mkdir(parents=True)
    (nested / "Dockerfile").write_text(
        "FROM python:latest\nUSER root\n",
        encoding="utf-8",
    )
    generated = tmp_path / "node_modules" / "example"
    generated.mkdir(parents=True)
    (generated / "Dockerfile").write_text(
        "FROM python:latest\nUSER root\n",
        encoding="utf-8",
    )

    docker_findings = scanner._dockerfile_policy(tmp_path)

    assert any(item.path and item.path.replace("\\", "/").endswith("services/api/Dockerfile") for item in docker_findings)
    assert not any(item.path and "node_modules" in item.path.replace("\\", "/") for item in docker_findings)


def test_dockerfile_policy_skips_symlinked_dockerfiles(tmp_path: Path):
    outside = tmp_path.parent / "outside-Dockerfile"
    outside.write_text("FROM python:latest\nUSER root\n", encoding="utf-8")
    link = tmp_path / "Dockerfile.external"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are unavailable in this environment")

    docker_findings = scanner._dockerfile_policy(tmp_path)
    assert not any(
        item.path and item.path.endswith("Dockerfile.external")
        for item in docker_findings
    )

@pytest.mark.parametrize(
    ("tool", "filename", "check_name", "images"),
    [
        ("semgrep", None, "semgrep", None),
        ("pip-audit", "requirements.txt", "pip-audit", None),
        ("npm", "package-lock.json", "npm-audit", None),
        ("trivy", None, "trivy-image", ["alpine:latest"]),
    ],
)
def test_scan_marks_malformed_external_scanner_reports_as_errors(
    tmp_path: Path, monkeypatch, tool, filename, check_name, images
):
    if filename:
        (tmp_path / filename).write_text("{}\n", encoding="utf-8")

    monkeypatch.setattr(
        scanner.shutil,
        "which",
        lambda name: f"/fake/{name}" if name == tool else None,
    )

    def malformed_report(command, cwd):
        return subprocess.CompletedProcess(command, 0, "{", "")

    monkeypatch.setattr(scanner, "_run", malformed_report)

    result = scan(tmp_path, images=images)

    assert result.checks[check_name] == "error"
    assert any(
        finding.check == check_name and finding.severity == "warning"
        for finding in result.findings
    )


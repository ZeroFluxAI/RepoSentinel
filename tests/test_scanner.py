from pathlib import Path

from reposentinel.scanner import scan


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

from pathlib import Path

from reposentinel.scanner import scan


def test_local_only_reports_missing_workflows(tmp_path: Path):
    result = scan(tmp_path, local_only=True)
    assert result.checks["local-policy"] == "completed"
    assert any(item.title == "No GitHub Actions workflows" for item in result.findings)


def test_explicit_permissions_pass(tmp_path: Path):
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "ci.yml").write_text("name: CI\npermissions:\n  contents: read\n", encoding="utf-8")
    result = scan(tmp_path, local_only=True)
    assert not any(item.title == "Missing explicit workflow permissions" for item in result.findings)


def test_write_all_permissions_flagged(tmp_path: Path):
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "ci.yml").write_text("permissions: write-all\n", encoding="utf-8")
    result = scan(tmp_path, local_only=True)
    assert any(item.title == "Workflow grants write-all permissions" for item in result.findings)

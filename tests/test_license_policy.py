import json
from pathlib import Path

from reposentinel.license_policy import license_policy
from reposentinel.scanner import scan


def test_denied_license_matches_identifier_in_compound_expression(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "license": "MIT OR AGPL-3.0-only"}),
        encoding="utf-8",
    )
    findings = license_policy(tmp_path, {"denied_licenses": ["AGPL-3.0-only"]})
    assert len(findings) == 1
    assert findings[0].rule_id == "license/denied/package.json/AGPL-3.0-only"


def test_license_matching_uses_complete_identifiers(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "license": "MIT"}),
        encoding="utf-8",
    )
    assert license_policy(tmp_path, {"denied_licenses": ["MIT-0"]}) == []


def test_missing_license_is_only_reported_when_required(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    assert license_policy(tmp_path, {}) == []
    findings = license_policy(tmp_path, {"require_declared_license": True})
    assert len(findings) == 1
    assert findings[0].rule_id == "license/undeclared/package.json"


def test_pyproject_license_expression_is_checked(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nlicense = "GPL-3.0-only"\n',
        encoding="utf-8",
    )
    findings = license_policy(tmp_path, {"denied_licenses": ["GPL-3.0-only"]})
    assert len(findings) == 1
    assert findings[0].path.endswith("/pyproject.toml") or findings[0].path == "pyproject.toml"


def test_invalid_deny_list_is_reported(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"name":"demo","license":"MIT"}', encoding="utf-8")
    findings = license_policy(tmp_path, {"denied_licenses": "MIT"})
    assert len(findings) == 1
    assert findings[0].rule_id == "license/invalid-deny-list"


def test_scan_runs_license_policy_and_reports_configured_denial(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"name":"demo","license":"AGPL-3.0-only"}',
        encoding="utf-8",
    )
    (tmp_path / ".reposentinel.toml").write_text(
        '[policy]\ndenied_licenses = ["AGPL-3.0-only"]\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    assert result.checks["license-policy"] == "completed"
    assert any(item.check == "license-policy" for item in result.findings)


def test_license_check_can_be_disabled(tmp_path: Path):
    (tmp_path / "package.json").write_text(
        '{"name":"demo","license":"AGPL-3.0-only"}',
        encoding="utf-8",
    )
    (tmp_path / ".reposentinel.toml").write_text(
        '[checks]\nlicense_policy = false\n[policy]\ndenied_licenses = ["AGPL-3.0-only"]\n',
        encoding="utf-8",
    )
    result = scan(tmp_path, local_only=True)
    assert "license-policy" not in result.checks
    assert not any(item.check == "license-policy" for item in result.findings)

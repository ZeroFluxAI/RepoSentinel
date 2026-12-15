import json
import subprocess

import pytest

from reposentinel.container_scan import parse_trivy_report, validate_image_reference
from reposentinel.scanner import scan


def _trivy_report():
    return json.dumps({
        "Results": [{
            "Target": "alpine:3.19",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-12345",
                "PkgName": "busybox",
                "InstalledVersion": "1.36.1",
                "FixedVersion": "1.36.2",
                "Severity": "HIGH",
                "Title": "Example package vulnerability",
            }],
        }]
    })


def test_trivy_report_normalizes_vulnerability_without_raw_diagnostics():
    findings = parse_trivy_report(_trivy_report(), "alpine:3.19")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.check == "trivy-image"
    assert "busybox" in finding.message
    assert "1.36.2" in finding.message
    assert finding.rule_id.startswith("trivy/")


@pytest.mark.parametrize("image", ["--help", "https://registry.example/app", "bad image", ""])
def test_invalid_image_reference_is_rejected(image):
    with pytest.raises(ValueError):
        validate_image_reference(image)


def test_explicit_image_scan_invokes_trivy_with_fixed_arguments(tmp_path, monkeypatch):
    from reposentinel import scanner

    commands = []
    monkeypatch.setattr(
        scanner.shutil,
        "which",
        lambda name: "/usr/bin/trivy" if name == "trivy" else None,
    )

    def fake_run(command, cwd):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, _trivy_report(), "")

    monkeypatch.setattr(scanner, "_run", fake_run)
    result = scan(tmp_path, images=["registry.example/team/app:1.2.3"])
    assert result.checks["trivy-image"] == "completed"
    assert any(item.check == "trivy-image" for item in result.findings)
    assert commands[0][1:5] == ["image", "--scanners", "vuln", "--format"]
    assert commands[0][-1] == "registry.example/team/app:1.2.3"


def test_trivy_missing_is_reported_as_skipped(tmp_path, monkeypatch):
    from reposentinel import scanner

    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    result = scan(tmp_path, images=["alpine:3.19"])
    assert result.checks["trivy-image"] == "skipped: Trivy executable not installed"


def test_empty_trivy_results_are_a_clean_report():
    assert parse_trivy_report('{"Results": null}', "alpine:3.19") == []


def test_trivy_timeout_is_reported_as_error_without_leaking_diagnostics(tmp_path, monkeypatch):
    from reposentinel import scanner

    monkeypatch.setattr(
        scanner.shutil,
        "which",
        lambda name: "/usr/bin/trivy" if name == "trivy" else None,
    )

    def timeout(command, cwd):
        raise subprocess.TimeoutExpired(command, 180, output="sensitive diagnostic")

    monkeypatch.setattr(scanner, "_run", timeout)
    result = scan(tmp_path, images=["alpine:3.19"])
    assert result.checks["trivy-image"] == "error"
    failure = next(item for item in result.findings if item.rule_id == "trivy/execution-error/alpine:3.19")
    assert "sensitive diagnostic" not in failure.message

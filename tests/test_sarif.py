from pathlib import Path

from reposentinel.cli import _sarif_report
from reposentinel.models import Finding, ScanResult


def test_sarif_report_contains_rule_and_location(tmp_path: Path):
    result = ScanResult(target=str(tmp_path), findings=[
        Finding("local-policy", "high", "Risky workflow", "Reduce permissions.", ".github/workflows/ci.yml", 4)
    ])
    report = _sarif_report(result)
    assert report["version"] == "2.1.0"
    finding = report["runs"][0]["results"][0]
    assert finding["ruleId"] == "reposentinel/local-policy/risky-workflow"
    assert len(finding["partialFingerprints"]["reposentinel/v1"]) == 64
    assert finding["locations"][0]["physicalLocation"]["region"]["startLine"] == 4


def test_cli_converts_scanner_timeout_to_exit_code_two(monkeypatch, capsys):
    import subprocess
    import sys

    from reposentinel import cli

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(["semgrep"], 180)

    monkeypatch.setattr(cli, "scan", timeout)
    monkeypatch.setattr(sys, "argv", ["reposentinel", "scan", "."])
    assert cli.main() == 2
    assert "RepoSentinel error:" in capsys.readouterr().err


def test_sarif_maps_informational_findings_to_note():
    result = ScanResult(target="repo", findings=[
        Finding("policy", "info", "Informational note", "No action required.", rule_id="policy/info")
    ])
    report = _sarif_report(result)
    assert report["runs"][0]["results"][0]["level"] == "note"


def test_sarif_includes_opt_in_ai_explanation_as_property():
    result = ScanResult(target="repo", findings=[
        Finding(
            "policy", "warning", "Finding", "Details.",
            ai_explanation="Review and pin the action to a verified commit.",
        )
    ])
    report = _sarif_report(result)
    assert report["runs"][0]["results"][0]["properties"]["aiExplanation"].startswith("Review and pin")

import json

import pytest

from reposentinel.baseline import apply_baseline, write_baseline
from reposentinel.models import Finding, ScanResult


def _result():
    return ScanResult(target=".", findings=[
        Finding("terraform", "high", "Public ingress", "Restrict ingress.", "main.tf", 3, "terraform/public"),
        Finding("docker", "info", "Informational note", "Review context."),
    ])


def test_baseline_round_trip_marks_exact_fingerprints(tmp_path):
    result = _result()
    path = tmp_path / "baseline.json"
    assert write_baseline(result, path) == 1
    assert apply_baseline(result, path) == 1
    assert result.findings[0].baselined is True
    assert result.findings[1].baselined is False
    assert result.to_dict()["baselined_count"] == 1


def test_baseline_write_is_deterministic(tmp_path):
    result = _result()
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    write_baseline(result, first)
    write_baseline(result, second)
    assert first.read_bytes() == second.read_bytes()


@pytest.mark.parametrize("payload, error", [
    ([], TypeError),
    ({"schema_version": 2, "tool": "RepoSentinel", "fingerprints": []}, ValueError),
    ({"schema_version": 1, "tool": "RepoSentinel", "fingerprints": ["invalid"]}, TypeError),
    ({"schema_version": 1, "tool": "RepoSentinel", "fingerprints": ["a" * 64, "a" * 64]}, ValueError),
])
def test_invalid_baseline_fails_closed(tmp_path, payload, error):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(error):
        apply_baseline(_result(), path)


def test_baseline_excludes_suppressed_findings(tmp_path):
    result = _result()
    result.findings[0].suppressed = True
    path = tmp_path / "baseline.json"
    assert write_baseline(result, path) == 0


def test_cli_fail_on_new_returns_zero_for_known_finding(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    result = _result()
    baseline = tmp_path / "baseline.json"
    write_baseline(result, baseline)
    monkeypatch.setattr(cli, "scan", lambda target, local_only=False, profile="balanced", images=None: _result())
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", ".", "--baseline", str(baseline), "--fail-on-new", "--format", "json"
    ])
    assert cli.main() == 0


def test_cli_fail_on_new_returns_one_for_new_finding(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    baseline_result = _result()
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline_result, baseline)
    changed = _result()
    changed.findings.append(Finding(
        "terraform", "high", "New issue", "Fix it.", "other.tf", 9, "terraform/new"
    ))
    monkeypatch.setattr(cli, "scan", lambda target, local_only=False, profile="balanced", images=None: changed)
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", ".", "--baseline", str(baseline), "--fail-on-new", "--format", "json"
    ])
    assert cli.main() == 1


def test_removed_finding_is_reported_as_stale_baseline_entry(tmp_path):
    original = _result()
    path = tmp_path / "baseline.json"
    write_baseline(original, path)
    current = ScanResult(target=".", findings=[])
    assert apply_baseline(current, path) == 0
    assert any(item.rule_id == "baseline/stale/" + original.findings[0].fingerprint[:12]
               for item in current.findings)


def test_sarif_marks_existing_and_new_findings_against_baseline(tmp_path):
    from reposentinel.cli import _sarif_report

    result = _result()
    path = tmp_path / "baseline.json"
    write_baseline(result, path)
    result.findings.append(Finding(
        "terraform", "high", "New issue", "Fix it.", "new.tf", 8, "terraform/new"
    ))
    apply_baseline(result, path)
    sarif = _sarif_report(result)
    states = {item["ruleId"]: item.get("baselineState") for item in sarif["runs"][0]["results"]}
    assert states["terraform/public"] == "unchanged"
    assert states["terraform/new"] == "new"


def test_baseline_profile_enables_regression_only_mode(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    result = _result()
    baseline = tmp_path / "baseline.json"
    write_baseline(result, baseline)
    monkeypatch.setattr(cli, "scan", lambda target, local_only=False, profile="balanced", images=None: _result())
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", ".", "--profile", "baseline", "--baseline", str(baseline), "--format", "json"
    ])
    assert cli.main() == 0

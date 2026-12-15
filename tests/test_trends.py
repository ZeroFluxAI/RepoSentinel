import json

import pytest

from reposentinel.models import Finding, ScanResult
from reposentinel.trends import (
    generate_trends,
    load_trend_input,
    snapshot_from_report,
    write_trends,
)


def _report(scanned_at, findings, risk):
    return {
        "scanned_at": scanned_at,
        "findings": findings,
        "observed_risk_index": risk,
    }


def test_trend_sorts_snapshots_and_calculates_deltas():
    earlier = snapshot_from_report(_report("2026-01-01T00:00:00Z", [
        {"severity": "high", "suppressed": False},
        {"severity": "warning", "suppressed": False},
        {"severity": "info", "suppressed": False},
    ], 35), "old.json")
    later = snapshot_from_report(_report("2026-02-01T00:00:00Z", [
        {"severity": "warning", "suppressed": False},
        {"severity": "high", "suppressed": True},
    ], 10), "new.json")
    trend = generate_trends([later, earlier])
    assert trend["points"][0]["source"] == "old.json"
    assert trend["change_since_first_snapshot"] == {
        "actionable_count": -1,
        "observed_risk_index": -25,
    }
    assert trend["points"][1]["suppressed_count"] == 1


def test_trend_input_rejects_missing_or_timezone_free_timestamps():
    with pytest.raises(TypeError, match="no scanned_at"):
        snapshot_from_report({"findings": []})
    with pytest.raises(ValueError, match="include a timezone"):
        snapshot_from_report({"scanned_at": "2026-01-01T00:00:00", "findings": []})


def test_trend_writer_loads_saved_json_and_creates_parent(tmp_path):
    report = _report("2026-03-01T00:00:00Z", [
        {"severity": "warning", "suppressed": False},
    ], 10)
    source = tmp_path / "scan.json"
    source.write_text(json.dumps(report), encoding="utf-8")
    snapshot = load_trend_input(source)
    output = tmp_path / "nested" / "trend.json"
    assert write_trends([snapshot], output) == 1
    assert json.loads(output.read_text(encoding="utf-8"))["snapshot_count"] == 1


def test_trend_rejects_malformed_findings():
    with pytest.raises(TypeError, match="malformed finding"):
        snapshot_from_report({
            "scanned_at": "2026-01-01T00:00:00Z",
            "findings": ["not-an-object"],
        })


def test_cli_writes_trend_including_current_scan(tmp_path, monkeypatch, capsys):
    import sys

    from reposentinel import cli

    previous = tmp_path / "previous.json"
    previous.write_text(json.dumps(_report("2026-01-01T00:00:00Z", [], 0)), encoding="utf-8")
    output = tmp_path / "trend.json"
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: ScanResult(
        "repo", findings=[Finding("policy", "warning", "Issue", "Details.")]
    ))
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", ".", "--local-only",
        "--trend-input", str(previous), "--trend-output", str(output),
    ])
    assert cli.main() == 1
    trend = json.loads(output.read_text(encoding="utf-8"))
    assert trend["snapshot_count"] == 2
    assert trend["points"][-1]["source"] == "current"
    assert "Trend report written" in capsys.readouterr().err

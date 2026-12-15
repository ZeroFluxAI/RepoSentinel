import hashlib
import json

from reposentinel.evidence import generate_evidence, write_evidence
from reposentinel.models import Finding, ScanResult


def test_evidence_bundle_is_scoped_and_discloses_limitations():
    result = ScanResult(
        "sample-repository",
        findings=[Finding("workflow-policy", "high", "Unpinned action", "Pin the action.")],
        checks={"workflow-policy": "completed"},
    )
    bundle = generate_evidence(result)
    assert bundle["schema_version"] == 1
    assert bundle["scope"]["target"] == "sample-repository"
    assert bundle["scope"]["scanned_at"] == result.scanned_at
    assert bundle["summary"]["actionable_count"] == 1
    assert bundle["integrity"]["algorithm"] == "sha256"
    assert bundle["integrity"]["signed"] is False
    assert any("not a compliance certification" in item for item in bundle["scope"]["limitations"])
    unsigned = {key: value for key, value in bundle.items() if key != "integrity"}
    canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    assert bundle["integrity"]["digest"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_evidence_writer_creates_parent_and_writes_valid_json(tmp_path):
    result = ScanResult("repo")
    output = tmp_path / "nested" / "evidence.json"
    assert write_evidence(result, output) == 0
    bundle = json.loads(output.read_text(encoding="utf-8"))
    assert bundle["summary"]["finding_count"] == 0


def test_cli_evidence_output(tmp_path, monkeypatch, capsys):
    import sys

    from reposentinel import cli

    output = tmp_path / "evidence.json"
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: ScanResult("repo"))
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", str(tmp_path), "--local-only", "--evidence-output", str(output)
    ])
    assert cli.main() == 0
    assert json.loads(output.read_text(encoding="utf-8"))["schema_version"] == 1
    assert "Evidence bundle written" in capsys.readouterr().err


def test_evidence_maps_only_internal_controls_and_preserves_coverage_states():
    result = ScanResult(
        "repo",
        findings=[
            Finding("gitleaks", "high", "Potential secret", "Redacted."),
            Finding("local-policy", "info", "No GitHub Actions workflows", "No workflow directory."),
        ],
        checks={
            "gitleaks": "completed",
            "semgrep": "skipped: executable not installed",
            "local-policy": "completed",
        },
    )
    controls = {
        item["control_id"]: item for item in generate_evidence(result)["internal_control_evidence"]
    }
    assert controls["RS-SECRET-WORKTREE-001"]["assessment"] == "findings_detected"
    assert controls["RS-SECRET-WORKTREE-001"]["active_finding_count"] == 1
    assert controls["RS-SAST-001"]["assessment"] == "not_assessed"
    assert controls["RS-WORKFLOW-POLICY-001"]["assessment"] == "not_applicable"
    assert all(item["control_framework_mapping"] is None for item in controls.values())


def test_evidence_tracks_osv_scanner_coverage_and_findings():
    result = ScanResult(
        "repo",
        findings=[Finding("osv-scanner", "high", "GHSA example", "Dependency advisory.")],
        checks={"osv-scanner": "completed"},
    )
    controls = {
        item["control_id"]: item
        for item in generate_evidence(result)["internal_control_evidence"]
    }
    assert controls["RS-DEPENDENCY-OSV-001"]["assessment"] == "findings_detected"
    assert controls["RS-DEPENDENCY-OSV-001"]["active_finding_count"] == 1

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

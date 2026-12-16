import json
import subprocess

from reposentinel import scanner
from reposentinel.scanner import scan


def test_osv_scanner_integrates_findings_when_binary_is_available(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.22\n", encoding="utf-8")
    report = {
        "results": [{
            "source": {"path": str(tmp_path / "go.mod"), "type": "lockfile"},
            "packages": [{
                "package": {"name": "github.com/example/dependency", "version": "1.0.0", "ecosystem": "Go"},
                "vulnerabilities": [{
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "summary": "Example vulnerability",
                    "database_specific": {"severity": "HIGH"},
                }],
            }],
        }]
    }

    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/osv-scanner" if name == "osv-scanner" else None)
    monkeypatch.setattr(
        scanner,
        "_run",
        lambda command, cwd: subprocess.CompletedProcess(command, 1, json.dumps(report), ""),
    )
    result = scan(tmp_path)
    assert result.checks["osv-scanner"] == "completed"
    finding = next(item for item in result.findings if item.check == "osv-scanner")
    assert finding.severity == "high"
    assert finding.path == "go.mod"


def test_osv_scanner_marks_malformed_report_as_error_not_clean(tmp_path, monkeypatch):
    (tmp_path / "Cargo.lock").write_text('version = 3\n', encoding="utf-8")
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/osv-scanner" if name == "osv-scanner" else None)
    monkeypatch.setattr(
        scanner,
        "_run",
        lambda command, cwd: subprocess.CompletedProcess(command, 0, "not-json", ""),
    )
    result = scan(tmp_path)
    assert result.checks["osv-scanner"] == "error"
    assert any(item.rule_id is None and item.title == "Invalid OSV-Scanner report" for item in result.findings)


def test_osv_scanner_can_be_disabled_in_repository_config(tmp_path, monkeypatch):
    (tmp_path / "Cargo.lock").write_text('version = 3\n', encoding="utf-8")
    (tmp_path / ".reposentinel.toml").write_text("[checks]\nosv_scanner = false\n", encoding="utf-8")
    monkeypatch.setattr(scanner.shutil, "which", lambda name: "/usr/bin/osv-scanner" if name == "osv-scanner" else None)
    monkeypatch.setattr(scanner, "_run", lambda *args: (_ for _ in ()).throw(AssertionError("must not run")))
    result = scan(tmp_path)
    assert result.checks["osv-scanner"] == "skipped: disabled in configuration"

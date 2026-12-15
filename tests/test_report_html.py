from reposentinel.models import Finding, ScanResult
from reposentinel.report_html import render_html


def test_html_report_escapes_all_finding_controlled_content():
    finding = Finding(
        "semgrep",
        "high",
        "<script>alert(1)</script>",
        "</p><img src=x onerror=alert(1)>",
        "<unsafe>.py",
        3,
        "python/xss",
        remediation="<svg onload=alert(1)>",
        ai_explanation="<script>alert(2)</script>",
    )
    result = ScanResult(target="<repo>", findings=[finding])
    rendered = render_html(result)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "&lt;svg onload=alert(1)&gt;" in rendered
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in rendered
    assert "Local AI explanation" in rendered
    assert "<script>" not in rendered
    assert "<img src=x" not in rendered
    assert "default-src 'none'" in rendered


def test_html_report_contains_scan_summary_and_no_remote_assets():
    result = ScanResult(
        target="repo",
        checks={"workflow-policy": "completed"},
        findings=[
            Finding("workflow-policy", "warning", "Missing permissions", "Set least privilege.")
        ],
    )
    rendered = render_html(result)
    assert "RepoSentinel security report" in rendered
    assert "Actionable" in rendered
    assert "workflow-policy" in rendered
    assert "https://" not in rendered
    assert "<script" not in rendered


def test_cli_writes_html_report_to_requested_output(tmp_path, monkeypatch):
    import sys

    from reposentinel import cli

    output = tmp_path / "report.html"
    monkeypatch.setattr(
        cli,
        "scan",
        lambda target, local_only=False, profile="balanced", images=None: ScanResult(target=str(target)),
    )
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", ".", "--local-only", "--format", "html", "--output", str(output)
    ])
    assert cli.main() == 0
    assert "<title>RepoSentinel scan report</title>" in output.read_text(encoding="utf-8")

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



def test_html_report_shows_candidate_priority_evidence_and_escapes_text():
    findings = [
        Finding(
            "gitleaks", "high", "<script>bad()</script>", "Secret found.",
            "<infra>.yaml", 1, "generic-api-key",
            remediation="Rotate the exposed credential.",
        ),
        Finding(
            "dockerfile-policy", "high", "Runs as root", "Use a non-root user.",
            "<infra>.yaml", 2, "dockerfile/user-root",
            remediation="Run as a dedicated non-root user.",
        ),
    ]
    result = ScanResult(target="test", findings=findings)
    rendered = render_html(result)
    assert "Candidate attack paths (1)" in rendered
    assert "high priority" in rendered
    assert "88/100" in rendered
    assert "Consolidated remediation guidance" in rendered
    assert "&lt;infra&gt;.yaml" in rendered
    assert "&lt;script&gt;bad()&lt;/script&gt;" in rendered
    assert "<script>bad()</script>" not in rendered

def test_html_report_prominently_labels_limited_scan_coverage():
    checks = {
        name: "completed"
        for name in (
            "local-policy", "dockerfile-policy", "kubernetes-policy", "terraform-policy",
            "api-secrets", "appsec-code", "gitleaks", "gitleaks-history", "semgrep", "pip-audit", "npm-audit", "osv-scanner",
        )
    }
    checks["trivy-image"] = "not requested"
    checks["gitleaks"] = "skipped: quick scan mode (built-in checks only)"
    result = ScanResult(target="repo", checks=checks)
    rendered = render_html(result)
    assert "Scan coverage: limited" in rendered
    assert "assessment inconclusive" in rendered
    assert "11/12 applicable checks completed" in rendered
    assert "1 skipped" in rendered
    assert "Missing statuses: none" in rendered
    assert "does not establish that the repository is secure" in rendered



def test_html_report_displays_per_scanner_finding_breakdown():
    result = ScanResult(target="repo", findings=[
        Finding("osv-scanner", "high", "Advisory", "Review dependency."),
        Finding("gitleaks", "warning", "Possible secret", "Redacted."),
    ])
    rendered = render_html(result)
    assert "Findings by scanner" in rendered
    assert "osv-scanner" in rendered
    assert "gitleaks" in rendered
    assert "Counts show reported findings, not unique vulnerabilities or exploitability." in rendered


def test_html_report_displays_triage_hint_and_structured_dependency_context():
    digest = Finding(
        "gitleaks", "high", "Potential secret", "Redacted.", "packages/i18n/src/i18n.lock",
        12, "generic-api-key", triage_classification="likely-generated-i18n-digest",
        triage_note="Review required; no suppression was applied.",
    )
    dependency = Finding(
        "osv-scanner", "high", "GHSA-1234: demo@1.0", "Advisory match.",
        "bun.lock", rule_id="osv/abc", dependency_name="demo", dependency_version="1.0",
        dependency_ecosystem="npm", advisory_id="GHSA-1234",
        advisory_aliases=["CVE-2026-1234"], fixed_versions=["2.0"],
        dependency_relationship="unknown", reachability_status="not-assessed",
    )
    rendered = render_html(ScanResult(target="repo", findings=[digest, dependency]))

    assert "Triage hint:" in rendered
    assert "likely-generated-i18n-digest" in rendered
    assert "no suppression was applied" in rendered
    assert "Dependency triage context" in rendered
    assert "Reachability: not-assessed" in rendered
    assert "Fixed versions in advisory: 2.0" in rendered

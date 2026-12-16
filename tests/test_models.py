from reposentinel.models import Finding, ScanResult


def test_finding_fingerprint_is_stable_and_serialized():
    first = Finding("gitleaks", "high", "Potential secret", "Redacted.", "src/app.py", 9, "generic-api-key")
    second = Finding("gitleaks", "high", "Potential secret", "Different safe explanation.", "src/app.py", 9, "generic-api-key")
    assert first.fingerprint == second.fingerprint
    assert len(first.fingerprint) == 64
    assert first.to_dict()["fingerprint"] == first.fingerprint


def test_scan_result_deduplicates_identical_finding_identity():
    finding = Finding("semgrep", "warning", "Issue", "Details.", "app.py", 4, "python.test")
    result = ScanResult("repo", findings=[finding, finding])
    result.deduplicate_findings()
    assert len(result.findings) == 1


def test_informational_findings_do_not_fail_scan():
    result = ScanResult("repo", findings=[
        Finding("policy", "info", "Informational note", "No action required.")
    ])
    assert not result.has_findings


def test_low_severity_findings_still_fail_scan():
    result = ScanResult("repo", findings=[
        Finding("npm-audit", "low", "Low severity advisory", "Review package.")
    ])
    assert result.has_findings


def test_observed_risk_index_uses_documented_weights_and_caps_at_100():
    result = ScanResult("repo", findings=[
        Finding("a", "critical", "Critical", "x"),
        Finding("b", "high", "High", "x"),
        Finding("c", "warning", "Warning", "x"),
        Finding("d", "low", "Low", "x"),
    ])
    assert result.observed_risk_index == 78
    assert result.observed_risk_rating == "critical"
    assert result.to_dict()["risk_index_method"]["version"] == 1


def test_observed_risk_excludes_suppressed_but_includes_baselined_findings():
    result = ScanResult("repo", findings=[
        Finding("a", "high", "Suppressed", "x", suppressed=True),
        Finding("b", "warning", "Baselined", "x", baselined=True),
        Finding("c", "info", "Info", "x"),
    ])
    assert result.observed_risk_index == 10
    assert result.observed_risk_rating == "low"


def test_observed_risk_index_is_bounded_and_unknown_severity_is_not_weighted():
    result = ScanResult("repo", findings=[
        Finding(str(i), "critical", "Critical", "x") for i in range(4)
    ] + [Finding("unknown", "unexpected", "Unknown", "x")])
    assert result.observed_risk_index == 100

def test_scan_coverage_marks_quick_scan_as_limited():
    result = ScanResult("repo", checks={
        "local-policy": "completed",
        "dockerfile-policy": "completed",
        "gitleaks": "skipped: quick scan mode (built-in checks only)",
        "semgrep": "skipped: quick scan mode (built-in checks only)",
        "trivy-image": "not requested",
    })
    coverage = result.to_dict()["scan_coverage"]
    assert coverage["state"] == "limited"
    assert coverage["checks_completed"] == 2
    assert coverage["checks_skipped"] == 2
    assert coverage["checks_not_applicable"] == 1
    assert coverage["completed_percent"] == 50
    assert result.to_dict()["risk_assessment_status"] == "inconclusive"


def test_scan_coverage_marks_missing_engine_as_incomplete():
    result = ScanResult("repo", checks={
        "local-policy": "completed",
        "osv-scanner": "skipped: executable not installed",
    })
    coverage = result.to_dict()["scan_coverage"]
    assert coverage["state"] == "incomplete"
    assert coverage["completed_percent"] == 50


def test_scan_coverage_is_complete_when_all_applicable_checks_complete():
    result = ScanResult("repo", checks={
        "local-policy": "completed",
        "osv-scanner": "completed",
        "trivy-image": "not requested",
    })
    coverage = result.to_dict()["scan_coverage"]
    assert coverage["state"] == "complete"
    assert coverage["completed_percent"] == 100
    assert result.to_dict()["risk_assessment_status"] == "findings-based"


def test_scan_coverage_does_not_hide_disabled_engines_inside_quick_scan():
    result = ScanResult("repo", checks={
        "local-policy": "completed",
        "gitleaks": "skipped: quick scan mode (built-in checks only)",
        "semgrep": "skipped: disabled in configuration",
    })
    assert result.to_dict()["scan_coverage"]["state"] == "incomplete"

def test_scan_coverage_counts_partial_and_failed_engines():
    result = ScanResult("repo", checks={
        "local-policy": "completed",
        "gitleaks": "error",
        "gitleaks-history": "partial: shallow repository",
        "npm-audit": "not applicable: no package-lock.json",
    })
    coverage = result.to_dict()["scan_coverage"]
    assert coverage["state"] == "incomplete"
    assert coverage["checks_failed"] == 1
    assert coverage["checks_partial"] == 1
    assert coverage["completed_percent"] == 33

def test_scan_with_no_recorded_checks_has_unknown_coverage():
    result = ScanResult("repo")
    coverage = result.to_dict()["scan_coverage"]
    assert coverage["state"] == "unknown"
    assert coverage["completed_percent"] == 0
    assert result.to_dict()["risk_assessment_status"] == "inconclusive"



def test_report_includes_schema_version_for_stale_report_detection():
    result = ScanResult("repo", checks={"local-policy": "completed"})
    report = result.to_dict()
    assert report["report_schema_version"] == 2
    assert "scan_coverage" in report
    assert report["risk_assessment_status"] == "findings-based"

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

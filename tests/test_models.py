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

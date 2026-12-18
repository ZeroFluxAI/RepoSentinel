import json

import pytest

from reposentinel.osv import parse_osv_report


def _report(root, vulnerabilities=None):
    return {
        "results": [{
            "source": {"path": str(root / "Cargo.lock"), "type": "lockfile"},
            "packages": [{
                "package": {"name": "regex", "version": "1.5.1", "ecosystem": "crates.io"},
                "vulnerabilities": vulnerabilities if vulnerabilities is not None else [{
                    "id": "GHSA-m5pq-gvj9-9vr8",
                    "aliases": ["CVE-2022-24713", "RUSTSEC-2022-0013"],
                    "summary": "Regular expression denial of service.",
                    "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                    "affected": [{
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.5.5"}]}]
                    }],
                }],
            }],
        }]
    }


def test_osv_report_normalizes_vulnerability_and_fixed_version(tmp_path):
    findings = parse_osv_report(json.dumps(_report(tmp_path)), tmp_path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "osv-scanner"
    assert finding.severity == "high"
    assert finding.path == "Cargo.lock"
    assert "regex@1.5.1" in finding.title
    assert "GHSA-m5pq-gvj9-9vr8" in finding.message
    assert "CVE-2022-24713" in finding.message
    assert "1.5.5" in finding.remediation
    assert finding.rule_id.startswith("osv/")


def test_osv_report_uses_database_severity_and_warning_fallback(tmp_path):
    report = _report(tmp_path, [
        {"id": "CVE-2026-1234", "database_specific": {"severity": "CRITICAL"}},
        {"id": "GHSA-aaaa-bbbb-cccc", "summary": "No CVSS score"},
    ])
    findings = parse_osv_report(json.dumps(report), tmp_path)
    assert [item.severity for item in findings] == ["critical", "warning"]


def test_osv_report_does_not_expose_paths_outside_target(tmp_path):
    report = _report(tmp_path)
    report["results"][0]["source"]["path"] = str(tmp_path.parent / "outside.lock")
    finding = parse_osv_report(json.dumps(report), tmp_path)[0]
    assert finding.path is None
    assert str(tmp_path.parent) not in finding.message


@pytest.mark.parametrize("output", ["not-json", "{}", '{"results":{}}'])
def test_osv_report_rejects_invalid_json_or_shape(tmp_path, output):
    with pytest.raises((TypeError, ValueError)):
        parse_osv_report(output, tmp_path)


def test_osv_report_rejects_malformed_vulnerability_identity(tmp_path):
    report = _report(tmp_path, [{"id": "../bad"}])
    with pytest.raises(ValueError, match="ID"):
        parse_osv_report(json.dumps(report), tmp_path)


def test_osv_finding_exposes_structured_dependency_context_without_claiming_reachability(tmp_path):
    finding = parse_osv_report(json.dumps(_report(tmp_path)), tmp_path)[0]
    payload = finding.to_dict()

    assert payload["dependency_name"] == "regex"
    assert payload["dependency_version"] == "1.5.1"
    assert payload["dependency_ecosystem"] == "crates.io"
    assert payload["advisory_id"] == "GHSA-m5pq-gvj9-9vr8"
    assert payload["advisory_aliases"] == ["CVE-2022-24713", "RUSTSEC-2022-0013"]
    assert payload["fixed_versions"] == ["1.5.5"]
    assert payload["dependency_relationship"] == "unknown"
    assert payload["reachability_status"] == "not-assessed"

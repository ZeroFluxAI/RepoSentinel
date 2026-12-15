from pathlib import Path

import yaml


def _contract():
    root = Path(__file__).resolve().parents[1]
    return yaml.safe_load((root / "openapi.yaml").read_text(encoding="utf-8"))


def test_openapi_contract_is_versioned_and_secured_by_default():
    contract = _contract()
    assert contract["openapi"] == "3.1.0"
    assert contract["info"]["version"] == "1.0.0"
    assert contract["security"] == [{"BearerAuth": []}]
    assert contract["paths"]["/v1/health"]["get"]["security"] == []
    assert contract["paths"]["/v1/repositories/{repository_id}/scans"]["post"].get("security", contract["security"]) == contract["security"]


def test_scan_request_uses_registered_repository_and_not_arbitrary_paths():
    contract = _contract()
    schema = contract["components"]["schemas"]["ScanRequest"]
    assert "profile" in schema["required"]
    assert "path" not in schema["properties"]
    assert "repository_url" not in schema["properties"]
    assert schema["properties"]["profile"]["enum"] == ["strict", "balanced", "baseline"]
    assert schema["allOf"][0]["then"]["required"] == ["baseline_id"]


def test_findings_endpoint_is_paginated_and_redaction_aware():
    contract = _contract()
    endpoint = contract["paths"]["/v1/scans/{scan_id}/findings"]["get"]
    parameter_names = {item["name"] for item in endpoint["parameters"]}
    assert {"limit", "cursor", "include_suppressed"} <= parameter_names
    finding = contract["components"]["schemas"]["Finding"]
    assert finding["properties"]["fingerprint"]["pattern"] == "^[0-9a-f]{64}$"
    assert "remediation" in finding["properties"]

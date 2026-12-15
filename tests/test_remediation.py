from reposentinel.cli import _sarif_report
from reposentinel.models import Finding, ScanResult
from reposentinel.remediation import add_remediation_guidance, remediation_for


def test_parameterized_terraform_rule_gets_specific_guidance():
    finding = Finding(
        "terraform-policy",
        "high",
        "Public SSH ingress",
        "Restrict ingress.",
        "main.tf",
        12,
        "terraform/aws-public-ingress/edge/0",
    )
    guidance = remediation_for(finding)
    assert guidance is not None
    assert "source CIDRs" in guidance


def test_gitleaks_guidance_never_requests_secret_disclosure():
    finding = Finding(
        "gitleaks",
        "high",
        "Potential secret",
        "A secret was detected.",
        "app.py",
        4,
        "generic-api-key",
    )
    guidance = remediation_for(finding)
    assert "rotate" in guidance.lower()
    assert "Do not paste secret values" in guidance


def test_guidance_is_included_in_json_and_sarif():
    finding = Finding(
        "workflow-policy",
        "warning",
        "Missing permissions",
        "Declare least privilege.",
        ".github/workflows/ci.yml",
        None,
        "workflow/missing-permissions",
    )
    result = ScanResult(target=".", findings=[finding])
    add_remediation_guidance(result)
    assert result.to_dict()["findings"][0]["remediation"]
    sarif = _sarif_report(result)
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert "help" in rule
    assert rule["help"]["text"] == finding.remediation

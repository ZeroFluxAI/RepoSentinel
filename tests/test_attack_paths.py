import json

from reposentinel.attack_paths import build_attack_paths
from reposentinel.models import Finding


def finding(check, rule_id, path="infra/main.tf", severity="high", **kwargs):
    return Finding(
        check=check,
        severity=severity,
        title=rule_id,
        message="Evidence for test",
        path=path,
        rule_id=rule_id,
        **kwargs,
    )


def test_correlates_terraform_exposure_and_privilege_with_triage():
    findings = [
        finding("terraform-policy", "terraform/aws-public-ingress/web/0"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0"),
    ]
    result = build_attack_paths(findings)
    assert result["schema_version"] == 2
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["categories"] == ["exposure", "privilege"]
    assert candidate["stages"] == candidate["categories"]
    assert candidate["confidence"] == "low"
    assert candidate["triage"]["score"] == 88
    assert candidate["triage"]["priority"] == "high"
    assert candidate["triage"]["method"] == "highest-severity-base-plus-category-diversity-v1"


def test_correlates_secret_and_container_privilege_with_remediation():
    findings = [
        finding("gitleaks", "generic-api-key", "Dockerfile", remediation="Rotate the credential."),
        finding(
            "dockerfile-policy",
            "dockerfile/user-root",
            "Dockerfile",
            remediation="Use a non-root account.",
        ),
    ]
    candidate = build_attack_paths(findings)["candidates"][0]
    assert candidate["categories"] == ["privilege", "secret"]
    assert len(candidate["remediation_guidance"]) == 2
    assert all(item["remediation"] for item in candidate["evidence"])


def test_suppressed_findings_are_excluded_and_baselined_are_retained():
    findings = [
        finding("terraform-policy", "terraform/aws-public-ingress/web/0", baselined=True),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0", suppressed=True),
    ]
    assert build_attack_paths(findings)["candidate_count"] == 0
    findings[1].suppressed = False
    result = build_attack_paths(findings)
    assert result["candidate_count"] == 1
    assert any(item["baselined"] for item in result["candidates"][0]["evidence"])


def test_does_not_link_different_files_or_unrelated_dependencies():
    findings = [
        finding("terraform-policy", "terraform/aws-public-ingress/web/0", "infra/network.tf"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0", "infra/iam.tf"),
        finding("osv-scanner", "osv/example", "infra/network.tf"),
    ]
    assert build_attack_paths(findings)["candidate_count"] == 0


def test_candidate_output_is_deterministic_under_input_permutation():
    findings = [
        finding("terraform-policy", "terraform/aws-public-ingress/web/0"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/worker/1", severity="critical"),
    ]
    first = build_attack_paths(findings)
    second = build_attack_paths(list(reversed(findings)))
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_unknown_and_mismatched_rules_do_not_create_candidates():
    findings = [
        finding("gitleaks", "terraform/aws-public-ingress/web/0"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0"),
        finding("workflow-policy", "workflow/not-a-supported-rule"),
    ]
    assert build_attack_paths(findings)["candidate_count"] == 0



def test_critical_severity_caps_candidate_triage_at_100():
    findings = [
        finding("terraform-policy", "terraform/aws-public-ingress/web/0", severity="critical"),
        finding("terraform-policy", "terraform/aws-iam-wildcard/admin/0", severity="critical"),
    ]
    candidate = build_attack_paths(findings)["candidates"][0]
    assert candidate["triage"]["score"] == 100
    assert candidate["triage"]["priority"] == "critical"

"""Rule-specific, defensive remediation guidance."""

from .models import Finding, ScanResult

_GUIDANCE = {
    "workflow/missing-permissions": "Declare top-level workflow permissions and grant only the scopes and access levels required by the workflow.",
    "workflow/unpinned-action": "Pin the action or reusable workflow to a full 40-character commit SHA, keep the release tag in a comment, and update the pin through a reviewed process.",
    "workflow/write-all": "Replace write-all with explicit least-privilege permissions; prefer read-only defaults and elevate only the job that needs write access.",
    "workflow/job-write-all": "Replace job-level write-all with explicit permissions limited to that job's required scopes.",
    "dockerfile/user-root": "Run the application as a dedicated non-root user. Create the user explicitly and verify file ownership and runtime requirements before changing the image.",
    "dockerfile/missing-user": "Verify the base image's default identity and add an explicit non-root USER instruction when compatible with the application.",
    "dockerfile/unpinned-base-image": "Pin the base image to a maintained version tag or immutable digest, and establish a controlled update process.",
    "dockerfile/remote-add": "Download remote artifacts in a controlled build step, verify a trusted checksum or signature, then COPY the verified artifact.",
    "kubernetes/privileged": "Remove privileged mode unless strictly necessary; use narrowly scoped Linux capabilities and a non-root security context.",
    "kubernetes/privilege-escalation": "Set allowPrivilegeEscalation to false unless the workload has a documented requirement.",
    "kubernetes/read-only-root-filesystem": "Enable readOnlyRootFilesystem and mount narrowly scoped writable volumes only where the application requires them.",
    "kubernetes/host-network": "Disable host networking unless required; use Kubernetes Services and NetworkPolicies for connectivity.",
    "kubernetes/host-path": "Replace hostPath mounts with managed volumes or narrowly scoped persistent volumes.",
    "terraform/aws-public-ingress": "Restrict security-group source CIDRs and expose only required ports to trusted networks; avoid global IPv4/IPv6 ranges.",
    "terraform/s3-public-acl": "Remove public ACL grants and enable S3 Block Public Access. Use explicit, reviewed bucket policies for approved sharing.",
    "terraform/aws-s3-public-access-block": "Enable all S3 Block Public Access controls unless an approved exception documents why a specific control must be disabled.",
    "terraform/aws-iam-wildcard": "Replace wildcard IAM actions and resources with the minimum actions and resource ARNs required by the workload.",
    "terraform/aws-rds-public": "Place database instances in private subnets and disable public accessibility unless an approved architecture requires otherwise.",
    "terraform/aws-rds-unencrypted": "Enable database storage encryption and select an approved KMS key where required.",
    "terraform/aws-ebs-unencrypted": "Enable EBS encryption and use an approved KMS key where required by policy.",
    "terraform/aws-public-ip": "Prefer private subnets and controlled egress; document and restrict any required public endpoint.",
    "terraform/azure-storage-hardening": "Require HTTPS and TLS 1.2 or newer, and disable anonymous blob/container access.",
    "terraform/azure-public-ingress": "Restrict the network security rule to trusted source prefixes and only the necessary destination ports.",
    "terraform/gcp-public-ingress": "Restrict firewall source ranges and allowed protocols/ports to trusted networks and required services.",
}


def remediation_for(finding: Finding) -> str | None:
    """Return authored guidance for a finding rule, without generating code changes."""
    rule_id = finding.rule_id or ""
    for prefix in sorted(_GUIDANCE, key=len, reverse=True):
        if rule_id == prefix or rule_id.startswith(prefix + "/"):
            return _GUIDANCE[prefix]
    if finding.check in {"gitleaks", "gitleaks-history"}:
        return "Revoke or rotate the exposed credential, remove it from the working tree, and follow your incident process for removing it from repository history. Do not paste secret values into tickets or logs."
    if finding.check == "pip-audit":
        return "Review the advisory and upgrade the affected dependency to a listed fixed version where available; run tests and regenerate dependency locks."
    if finding.check == "npm-audit":
        return "Review the advisory and upgrade the affected package to a non-vulnerable compatible version; review the resulting lockfile diff and run tests."
    if finding.check == "trivy-image":
        return "Upgrade the affected image package or rebuild from a maintained base image; pin the resulting image digest and rescan before deployment."
    if finding.check == "semgrep":
        return "Review the Semgrep rule and affected code context, then apply the rule's secure coding recommendation and add a regression test."
    return None


def add_remediation_guidance(result: ScanResult) -> None:
    for finding in result.findings:
        if finding.remediation is None:
            finding.remediation = remediation_for(finding)

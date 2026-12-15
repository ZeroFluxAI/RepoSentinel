# Internal security review

**Review type:** developer self-assessment  
**Review date:** 2026-12-15  
**Independence:** not independent; this review was prepared by the project implementer and is not a penetration test, formal audit, or certification.

## Scope reviewed

- CLI scanning and normalized finding/report models.
- Built-in workflow, Dockerfile, Kubernetes, and Terraform policy checks.
- Gitleaks, Semgrep, pip-audit, npm audit, and opt-in Trivy execution boundaries.
- HTML, JSON, SARIF, SPDX, CycloneDX, evidence, and trend outputs.
- Optional local Ollama explanations and optional Slack aggregate notifications.
- GitHub Actions permissions, action pinning, and tag-triggered release workflow.
- Documented local SQLite/API architecture boundary.

## Positive security controls observed

- GitHub Actions workflows pin third-party actions to full commit SHAs. Current first-party checkout/setup/artifact actions use Node 24-compatible releases.
- Repository analysis runs with read-only contents permission. SARIF upload is isolated in a separate job with security-events write permission.
- Release builds run with read-only repository permissions. The separate release job receives contents write only after the build job succeeds and does not check out or execute repository source.
- Gitleaks findings are normalized without copying secret values or matched text into RepoSentinel findings. Gitleaks execution diagnostics are withheld from report output.
- HTML finding-controlled values are escaped and the static report uses a restrictive Content Security Policy.
- Local AI explanations are opt-in, restricted to loopback Ollama endpoints, disable environment proxy handling, send normalized finding metadata only, cap the response size, and treat generated text as untrusted.
- Slack scan notifications are opt-in, validate the Slack incoming-webhook endpoint, reject redirects, keep the webhook in an environment variable, and send aggregate metrics rather than finding text, file paths, or local repository paths. Separate main-branch CI/security failure jobs send only a repository/run link, use read-only permissions, and do not run on pull requests.
- Trend inputs are parsed as bounded JSON, require timezone-aware timestamps, and are never executed.
- Evidence exports distinguish assessed, not-assessed, and not-applicable internal controls. Their digest is unsigned and the export explicitly disclaims regulatory compliance.

## Residual risks and release blockers

| Area | Residual risk | Required action |
|---|---|---|
| Production service | The API contract and SQLite metadata layer are not a deployed, authenticated service. | Do not expose them publicly. Implement authentication, authorization, isolated workers, storage protection, retention, quotas, and tenant isolation before deployment. |
| Independent assurance | This review is not independent and does not prove the absence of vulnerabilities. | Obtain an independent security review before a production or public release. |
| Supply-chain provenance | Release artifacts are not signed and no build provenance attestation is generated. | Add signing, provenance, and verification before claiming artifact authenticity. |
| Repository governance | Workflow files cannot enforce repository-side branch/tag protection by themselves. | Require CI and security checks through repository rules and restrict who can create release tags. |
| Scanner coverage | Optional scanners may be skipped, supported manifests/rules are incomplete, and clean results do not prove safety. | Review check status and coverage on every scan; expand ecosystems and validate rules. |
| Compliance | Internal RepoSentinel control IDs are not CIS, NIST, ISO, or other framework mappings. | Validate external mappings against authoritative requirements before producing framework-specific compliance reports. |
| Remediation | Only reviewed, preview-only workflow permission changes are currently generated. | Keep automatic edits disabled; add previews only when the patch can be generated without guessing application-specific values. |
| Notifications | Slack scan summaries and main-branch workflow-failure alerts are implemented; broader monitoring and failure telemetry are not. | Add further monitoring integrations only with explicit data-sharing controls. |
| Evidence integrity | SHA-256 evidence and baseline files are unsigned and can be replaced by an actor with write access. | Store artifacts in a protected system and add signatures/attestations where stronger assurance is required. |

## Review conclusion

RepoSentinel has useful defensive scanning and reporting controls, but it is not a complete security platform, compliance product, or production service. The remaining blockers above must be addressed before making those claims. A successful automated CI/security workflow run is evidence that the configured checks completed; it is not a substitute for human review or independent assurance.

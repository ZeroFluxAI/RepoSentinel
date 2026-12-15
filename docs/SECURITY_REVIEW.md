# Internal security review

**Review type:** developer self-assessment  
**Review date:** 2026-12-15  
**Independence:** not independent; this review was prepared by the project implementer and is not a penetration test, formal audit, or certification.

## Scope reviewed

- CLI scanning and normalized finding/report models.
- Built-in workflow, Dockerfile, Kubernetes, and Terraform policy checks.
- Gitleaks, Semgrep, pinned pip-audit, npm audit, OSV-Scanner v2, and opt-in Trivy execution boundaries.
- HTML, JSON, SARIF, SPDX, CycloneDX, evidence, and trend outputs.
- Optional local Ollama explanations and optional Slack aggregate notifications.
- GitHub Actions permissions, action pinning, OSV reusable workflow, signed SLSA provenance, and tag-triggered release workflow.
- Documented local SQLite/API architecture boundary.

## Positive security controls observed

- GitHub Actions workflows pin third-party actions to full commit SHAs. Current first-party checkout/setup/artifact actions use Node 24-compatible releases.
- Repository analysis runs with read-only contents permission. SARIF upload is isolated in a separate job with security-events write permission.
- Release builds first run a blocking OSV scan of runtime dependencies and verify the built package version matches the requested tag. The build job uses read-only repository permissions plus narrowly scoped OIDC/attestation permissions. The separate release job receives contents write only after the build job succeeds, does not check out or execute repository source, and verifies downloaded artifact attestations before publishing.
- Gitleaks findings are normalized without copying secret values or matched text into RepoSentinel findings. Gitleaks execution diagnostics are withheld from report output.
- HTML finding-controlled values are escaped and the static report uses a restrictive Content Security Policy.
- Local AI explanations are opt-in, restricted to loopback Ollama endpoints, disable environment proxy handling, send normalized finding metadata only, cap the response size, and treat generated text as untrusted.
- Slack scan notifications are opt-in, validate the Slack incoming-webhook endpoint, reject redirects, keep the webhook in an environment variable, and send aggregate metrics rather than finding text, file paths, or local repository paths. Separate main-branch CI/security failure jobs send only a repository/run link, use read-only permissions, and do not run on pull requests.
- Trend inputs are parsed as bounded JSON, require timezone-aware timestamps, and are never executed.
- OSV-Scanner v2 findings are parsed from structured JSON with bounded identifiers, severity normalization, and repository-contained paths; the CI reusable workflow is pinned to a full commit SHA and reports dependency advisories to code scanning.
- Python CI security tools are exact-version pinned in `requirements-security.txt`; Dependabot is configured for weekly Python and GitHub Actions updates.
- `SECURITY.md` documents private vulnerability reporting, responsible disclosure, and response targets; the active response owner and GitHub private-reporting setting still require maintainer confirmation.
- Evidence exports distinguish assessed, not-assessed, and not-applicable internal controls. Their digest is unsigned and the export explicitly disclaims regulatory compliance.

## Residual risks and release blockers

| Area | Residual risk | Required action |
|---|---|---|
| Production service | The API contract and SQLite metadata layer are not a deployed, authenticated service. | Do not expose them publicly. Implement authentication, authorization, isolated workers, storage protection, retention, quotas, and tenant isolation before deployment. |
| Independent assurance | This review is not independent and does not prove the absence of vulnerabilities. | Obtain an independent security review before a production or public release. |
| Supply-chain provenance | Signed SLSA build provenance is generated for release distributions and verified before release publication; this has not yet been exercised end-to-end by a tag-triggered release. | Run a controlled prerelease workflow and independently verify the published attestations. |
| Repository governance | Workflow files cannot enforce repository-side branch/tag protection by themselves. | Require CI and security checks through repository rules and restrict who can create release tags. |
| Scanner coverage | The blocking OSV job scans application runtime dependencies. The pinned security-scanner toolchain has 26 known OSV advisories across six transitive packages as of the 15 Dec 2026 CI run; these remain visible in a separate advisory-only code-scanning job and are tracked in issue #12. | Resolve the upstream Semgrep/transitive dependency pins, rerun the toolchain scan, and keep the advisory report visible until clean. Other scanners may be skipped or miss unsupported manifests. |
| Compliance | Internal RepoSentinel control IDs are not CIS, NIST, ISO, or other framework mappings. | Validate external mappings against authoritative requirements before producing framework-specific compliance reports. |
| Remediation | Only reviewed, preview-only workflow permission changes are currently generated. | Keep automatic edits disabled; add previews only when the patch can be generated without guessing application-specific values. |
| Notifications | Slack scan summaries and main-branch workflow-failure alerts are implemented; broader monitoring and failure telemetry are not. | Configure and test the optional webhook secret and add further integrations only with explicit data-sharing controls. |
| Evidence integrity | SHA-256 evidence and baseline files are unsigned and can be replaced by an actor with write access. | Store artifacts in a protected system and add signatures/attestations where stronger assurance is required. |

## Review conclusion

RepoSentinel has useful defensive scanning and reporting controls, but it is not a complete security platform, compliance product, or production service. The remaining blockers above must be addressed before making those claims. A successful automated CI/security workflow run is evidence that the configured checks completed; it is not a substitute for human review or independent assurance.

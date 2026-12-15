# RepoSentinel Engineering Roadmap

This roadmap separates shipped capabilities from work that still needs implementation and verification.

## Phase 0 — Engineering baseline

- [x] Inspect CI, tests, packaging, and workflow permissions.
- [x] Fix lint and packaging compatibility issues.
- [x] Add Python 3.10, 3.11, and 3.12 CI coverage.
- [x] Isolate read-only analysis from write-capable SARIF and Gitleaks jobs.
- [x] Establish shared finding and scan-result models.
- [x] Upgrade pinned GitHub Actions to current Node 24-compatible releases to avoid deprecated Node 20 runtimes.

## Phase 1 — Core scanning engine

- [x] Parse GitHub Actions YAML safely and reject duplicate mapping keys.
- [x] Validate top-level and job-level workflow permissions.
- [x] Normalize Gitleaks, Semgrep, pip-audit, and npm audit findings.
- [x] Redact Gitleaks secret values and matched text from normalized output.
- [x] Add stable finding fingerprints and duplicate suppression.
- [x] Add SARIF partial fingerprints and severity mapping.
- [x] Fail closed when Gitleaks reports are missing or malformed.
- [x] Add parser, regression, and CLI timeout tests.

## Phase 2 — Security coverage

- [x] Scan the working tree and Git history for secrets.
- [x] Audit Python requirements and npm lockfiles.
- [x] Add initial Dockerfile hardening checks.
- [x] Evaluate the final Docker build stage's runtime user independently from builder-stage USER instructions.
- [x] Warn when Docker base images use mutable tags instead of immutable digests.
- [x] Add initial Kubernetes workload security checks.
- [x] Detect Kubernetes containers explicitly granted all Linux capabilities.
- [x] Detect explicitly enabled Kubernetes service-account token automount; do not flag omitted/default or explicitly disabled settings.
- [x] Detect explicit Kubernetes hostPort publication with valid numeric port bounds; warn for node-level exposure without assuming internet reachability.
- [x] Detect Kubernetes hostNetwork, hostPID/hostIPC, hostPath volumes, explicit effective UID 0, Unconfined seccomp profiles, Unmasked proc mounts, and Windows HostProcess containers; honor container-level security-context overrides.
- [x] Detect explicitly enabled Kubernetes Pod process-namespace sharing; leave omitted/default and explicitly disabled settings unflagged.
- [x] Generate a manifest-derived CycloneDX 1.5 SBOM for supported Python and npm manifests/lockfiles.
- [x] Validate generated CycloneDX 1.5 JSON against the official strict schema.
- [x] Add SPDX 2.3 JSON output from the supported Python and npm dependency inputs.
- [x] Add OSV-Scanner v2 vulnerability intelligence for supported ecosystems with normalized findings, safe paths, and explicit network-data-sharing documentation.
- [x] Add additional native SBOM extractors for pnpm/Yarn and Go/Rust lockfiles.
- [x] Add initial structural Terraform checks for public AWS ingress, S3 ACLs/public-access blocks, wildcard IAM grants, public RDS, unencrypted RDS/EBS storage, and EC2 public IP assignment.
- [x] Add initial Azure Storage/NSG and GCP firewall Terraform checks.
- [ ] Expand cloud-provider resource coverage and validate policies against provider schemas.
- [x] Detect Azure NSG public network access and permissive network ACL defaults for supported Key Vault, SQL Server, and Cosmos DB resources.
- [x] Detect Azure Storage accounts with permissive network-rule default actions.
- [x] Detect Azure NSG public ingress through singular/plural source-prefix fields, including IPv6 any-source ranges.
- [x] Detect SSH/RDP exposure inside Azure NSG and GCP firewall port ranges while avoiding unrelated web-only ranges.
- [x] Exclude disabled and egress-only Google Cloud firewall rules from public-ingress findings.
- [x] Detect public Google Cloud Storage IAM member/binding grants for object-read and administrative roles.
- [x] Detect unrestricted IPv4/IPv6 authorized networks on public-IP-enabled Google Cloud SQL instances.
- [x] Detect unconditional public principals in static AWS S3 bucket policies; conditional and non-public principals are not flagged by this check.
- [x] Detect unconditional wildcard AWS principals in static IAM role trust policies; condition-restricted and account-scoped principals are excluded.
- [x] Warn when eligible symmetric AWS KMS encryption keys explicitly disable automatic rotation; exclude asymmetric key specs.
- [x] Expand Python SBOM inputs to requirements text files, PEP 621 dependencies, Poetry/uv/PDM lockfiles, and Pipfile.lock (npm package-lock remains supported).
- [x] Add explicit opt-in Trivy container image vulnerability scanning with normalized findings.
- [ ] Add image digest/signature provenance verification and policy enforcement.
- [x] Flag mutable GitHub Actions and reusable-workflow references; require full 40-character commit SHA pins by default.
- [x] Configure weekly Dependabot updates for Python dependencies and pinned GitHub Actions.
- [x] Add signed SLSA build provenance and verify wheel/source attestations before GitHub release publication.
- [ ] Add a reviewed pin-update workflow for scanner binaries and reusable workflows.

## Phase 3 — Developer and security workflows

- [x] Add exact-fingerprint, reason-required finding suppressions with mandatory expiry and stale/expired reporting.
- [x] Add deterministic versioned fingerprint baselines and regression-only scans.
- [x] Add rule-specific remediation guidance to text, JSON, and SARIF output.
- [x] Add a preview-only, default-deny patch for workflows missing top-level permissions.
- [x] Deduplicate workflow permission previews, skip non-mapping YAML documents, and prevent preview artifacts from overwriting existing repository files; allow refresh of valid RepoSentinel preview artifacts.
- [ ] Expand safe fix previews to other rules only where changes can be generated without guessing application-specific values.
- [x] Add strict, balanced, and baseline policy profiles with distinct severity and regression-gate behavior.
- [x] Add actionable/suppressed/baseline scan summary counts and escaped GitHub Actions annotations for new findings.
- [x] Add regression tests for suppression expiry, baseline integrity, stale entries, and SARIF baseline states.

- [x] Add a versioned, transparent observed-risk index to JSON and HTML reports; suppressed findings are excluded and baseline findings remain counted.
- [x] Add escaped GitHub Actions priority annotations for new evidence-backed risk candidates, excluding baseline-only candidates and paths outside the scanned repository.
- [x] Extend opt-in Slack summaries with aggregate candidate counts and highest priority while keeping candidate paths and evidence private.

## Phase 4 — Platform architecture

- [x] Define a versioned OpenAPI 3.1 API contract and document the control-plane/worker boundary and security invariants.
- [x] Add tenant-scoped repository registration metadata and a transactional SQLite scan-job lifecycle with idempotency and worker claims.
- [x] Add local tenant-scoped append-only audit events for repository and scan lifecycle transitions.
- [ ] Add authenticated API integration and production storage controls; local actor IDs are not authentication.
- [x] Add a self-contained, XSS-escaped static HTML scan report.
- [ ] Add an authenticated dashboard and persistent scan history.
- [ ] Add role-based authorization and audit logs.
- [x] Schedule weekly security scans for the primary repository with manual workflow dispatch.
- [ ] Add multi-repository scheduling and notification integrations.
- [ ] Define storage, retention, and tenant-isolation controls.

## Phase 5 — Advanced capabilities and release

- [x] Add opt-in local Ollama explanations with loopback-only endpoint validation and finding-metadata-only prompts.
- [ ] Add provider-independent AI explanations only after explicit data-sharing and privacy controls are designed.
- [ ] Expand preview-only remediation patches to more rules without guessing application-specific values.
- [x] Add a scoped JSON security evidence bundle with explicit limitations and a SHA-256 integrity digest (not a signature or compliance attestation).
- [ ] Add validated framework-specific control mappings and compliance evidence exports.
- [x] Add offline security trend analytics across timestamped JSON scan reports.
- [x] Add opt-in, summary-only Slack scan notifications with a validated webhook boundary.
- [x] Add optional Slack failure alerts for main-branch Python CI and security workflow runs; PR runs do not receive the webhook secret.
- [x] Add OSV-Scanner v2 as a pinned CI reusable workflow with vulnerability findings uploaded to code scanning.
- [ ] Add broader monitoring integrations and failure telemetry.
- [x] Add operational runbooks for CI monitoring, scan failures, finding triage, evidence handling, and release operations.
- [x] Add tag-triggered GitHub release automation with isolated build/release permissions, test/lint gates, and wheel/source archive verification.
- [x] Refresh the threat model for image scanning, supply-chain pinning, suppressions, baselines, fix previews, and service foundations.
- [x] Create a release readiness checklist with explicit blockers and verification evidence.
- [x] Document an internal security self-assessment with residual risks and explicit production-release blockers.
- [ ] Complete an independent security review and clear all release-readiness blockers.

## SBOM scope

The current generator inventories requirements text files, PEP 621 project dependencies, Poetry/uv/PDM lockfiles, Pipfile.lock, npm package-lock entries, pnpm/Yarn lockfiles, Cargo.lock, and Go go.sum module/version entries. It does not resolve every Python transitive dependency, infer Go package reachability from go.sum, or inspect deployed artifacts. CycloneDX 1.5 JSON output is validated against the official strict schema; SPDX 2.3 output is generated from the same supported inventory.

## Verification rule

A checkbox is complete only after the implementation is committed and the relevant automated checks pass. A skipped external scanner is never treated as a pass. A clean scan is not proof that a repository is secure.

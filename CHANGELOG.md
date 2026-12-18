# Changelog

All notable changes are recorded here. This project has not yet published a stable 1.0.0 release.

## Unreleased

### Scanning and detection
- Add local browser dashboard scanning for local folders and public GitHub repository snapshots, with optional read-only GitHub token support for private repositories.
- Add structured GitHub repository source handling, temporary archive cleanup, loopback-only dashboard binding, scan cancellation, and explicit scan-check status reporting.
- Expand Dockerfile analysis for nested service Dockerfiles, multi-stage runtime-user evaluation, and mutable base-image tags.
- Expand Kubernetes policy coverage for privileged capabilities, host namespaces, hostPath, root UID, seccomp, proc mounts, HostProcess, service-account token automount, process namespaces, and hostPort exposure.
- Expand Terraform policy coverage for AWS, Azure, and GCP network exposure, IAM trust/grants, storage/database access, and selected encryption defaults.
- Add native SBOM extraction for pnpm, Yarn, Go, and Rust alongside supported Python/npm inputs; add SPDX 2.3 and strict CycloneDX 1.5 validation.
- Add OSV-Scanner v2 integration and structured advisory/dependency evidence, including explicit unknown relationship and unassessed reachability states.
- Improve npm lockfile validation and add generated localization digest triage that is limited to exact supported source locations and does not suppress or downgrade findings.

### Risk intelligence and reporting
- Add conservative evidence-based risk-candidate correlation, deterministic heuristic triage, and JSON/text/HTML/SARIF output.
- Add an observed-risk index with explicit coverage and interpretation limitations.
- Add structured dependency metadata, CVSS-derived severity handling, and source-aware triage evidence.
- Add escaped GitHub Actions finding and risk-candidate annotations.
- Add preview-only GitHub Actions permission remediation artifacts; previews do not edit scanned source files.
- Add finding suppressions with reason/expiry, stable fingerprints, baseline comparison, and rule-specific remediation guidance.
- Add scan trend summaries and opt-in local Ollama explanations that send normalized finding metadata rather than repository source files.
- Add opt-in Slack notifications containing aggregate scan information only.

### Platform, dashboard, and release engineering
- Add adaptive dark/light dashboard UI and public GitHub repository scanning.
- Add Windows dashboard smoke coverage, Python 3.10–3.12 CI, wheel/source distribution validation, and installed-wheel CLI smoke tests.
- Isolate repository analysis from write-scoped SARIF upload jobs and pin GitHub Actions to full commit SHAs.
- Add a blocking application-runtime OSV gate and a separate visible advisory-only scanner-toolchain report.
- Add signed SLSA provenance generation and isolated attestation verification before GitHub Release publication; the workflow does not publish to PyPI.
- Document security boundaries, operational procedures, release procedure, architecture, and release-readiness evidence.

### Known limitations
- Risk-candidate correlation and observed-risk scores are heuristic triage aids, not exploitability probabilities or proof of attack paths.
- Static Terraform/Kubernetes checks do not prove deployed cloud or runtime configuration and are not compliance certification.
- The dashboard is local-only; production API authentication, authorization, isolated workers, persistent scan history, quotas, retention, and tenant isolation are not implemented.
- Scanner-toolchain OSV advisories remain tracked in issue #12 and must not be hidden by suppressions or incompatible dependency overrides.
- The project remains pre-1.0 until independent review, owner-controlled repository governance, release workflow validation, and local user acceptance are complete.

## 0.1.0 - Initial development release
- Add Python CLI and normalized finding model.
- Add built-in GitHub Actions permission policy checks.
- Add optional Gitleaks, Semgrep, and pip-audit integrations.
- Add GitHub Actions security and Python CI workflows.
- Add initial tests, usage documentation, architecture notes, and threat model.

# Changelog

## Unreleased

- Parse GitHub Actions YAML safely, reject duplicate keys, and validate top-level/job permissions.
- Normalize redacted Gitleaks, Semgrep, pip-audit, and npm audit findings.
- Scan Git history for secrets when the target is a Git repository.
- Add Dockerfile and Kubernetes workload hardening checks.
- Add stable finding fingerprints, deduplication, and SARIF partial fingerprints.
- Add Python 3.10, 3.11, and 3.12 CI coverage and runtime dependency auditing.
- Isolate read-only repository analysis from write-capable SARIF upload and Gitleaks jobs.

## 0.1.0 - Initial development release

- Add Python CLI and normalized finding model.
- Add built-in GitHub Actions permission policy checks.
- Add optional Gitleaks, Semgrep, and pip-audit integrations.
- Add GitHub Actions security and Python CI workflows.
- Add initial tests, usage documentation, architecture notes, and threat model.

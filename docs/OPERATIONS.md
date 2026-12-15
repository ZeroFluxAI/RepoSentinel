# Operations and incident-response runbook

This runbook describes the currently implemented GitHub Actions workflows and local CLI behavior. It does not imply that RepoSentinel has a hosted monitoring service or on-call system.

## Routine monitoring

1. Open the repository's **Actions** page and review the latest **Python CI** and **RepoSentinel Security Gate** runs.
2. Confirm that the run corresponds to the current default-branch commit. A green run for an older commit is not evidence that the current revision passed.
3. The security workflow is configured for pushes, pull requests, manual dispatch, and a weekly run at 03:17 UTC on Mondays.
4. Inspect job-level results. A skipped scanner is not a pass; check the job log to determine whether a tool was unavailable or a target manifest was absent.
5. The Python CI security scanner versions are pinned in `requirements-security.txt`; Dependabot checks Python and GitHub Actions dependencies weekly. Review scanner-version changes and run regression fixtures before merging updates.
6. Download scan artifacts when investigating a result. The security workflow currently retains its scan artifacts for 14 days.

## Failed scan or CI run

- **Python CI:** inspect the failing matrix job, test traceback, and Ruff output. Reproduce with `python -m pytest` and `ruff check .` in a clean environment before changing code.
- **Repository analysis:** inspect the failing scanner step and its normalized report. Do not assume a missing report means no findings.
- **Gitleaks:** treat a detected credential as exposed. Revoke or rotate it first, then follow the organization's secret-removal and incident-response process. Do not copy the secret into an issue or chat.
- **Dependency audit:** identify the affected package and advisory, review fixed versions, update the manifest/lockfile through a reviewed change, and rerun the scan.
- **Semgrep or Trivy:** distinguish scanner execution failures from actual findings. Review tool output and version/database freshness; do not convert skipped or failed execution into a clean result.

## Finding triage

1. Review the rule, affected path/line, severity, and remediation guidance.
2. Confirm the finding in source context. RepoSentinel's checks can produce false positives and false negatives.
3. Prioritize exposed credentials and critical/high findings; coordinate dependency and infrastructure changes with service owners.
4. If an exception is necessary, use an exact finding fingerprint, a documented reason, and a finite expiry. Review suppression changes as security-sensitive code.
5. Use baseline mode for regression gating, not as a way to hide new risks. Review stale baseline entries and baseline file changes.
6. Treat local AI explanations as untrusted supplementary text. They are optional, use loopback Ollama only, and do not replace human verification.

## Report handling

- Treat JSON, SARIF, HTML, SBOM, and evidence exports as internal security information.
- Store and share artifacts only with authorized repository stakeholders.
- Evidence bundles contain the checks that ran and their findings. Their SHA-256 digest is unsigned and is not a compliance attestation.
- The observed-risk index is a heuristic based on detected findings; compare only reports produced with the same scoring-method version and similar scanner coverage.

## Service and production boundary

The OpenAPI contract and local SQLite job-store foundation are not a deployed service. Do not expose them as a production API. Authentication, authorization, isolated workers, production storage protection, retention controls, quotas, and tenant isolation must be implemented and independently reviewed first.

## Workflow failure alerts

When the repository secret `REPOSENTINEL_SLACK_WEBHOOK` is configured, the Python CI and security gate workflows send a minimal Slack notification for failures on the main branch. Pull-request runs do not run the notification jobs. If no secret is configured, the alert step is skipped. The notification contains the repository name and workflow-run URL, not scanner findings or secret values.

## Release operations

Follow [RELEASING.md](RELEASING.md). A tag-triggered release must pass tests, lint, package build, and archive checks before the write-scoped release job creates a GitHub Release. PyPI publishing and signed provenance are not configured.

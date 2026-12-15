# Usage

## Install

```bash
python -m pip install -e .
```

Optional scanners must be installed separately and available on PATH:

- Gitleaks
- Semgrep
- pip-audit (used when the target contains `requirements.txt`)
- npm (used for `npm audit` when the target contains `package-lock.json`)
- Terraform HCL parser (bundled; used for `*.tf` files)

When the target is a Git repository, RepoSentinel also runs Gitleaks against commit history. Shallow clones are reported as partial coverage; fetch the full history for a complete scan. This history check can be disabled with `gitleaks_history = false` under `[checks]` in `.reposentinel.toml`.

## Commands

Select a policy profile:

```bash
reposentinel scan . --profile balanced
reposentinel scan . --profile strict
reposentinel scan . --profile baseline --baseline .reposentinel-baseline.json
```

`strict` elevates missing workflow permissions and missing Dockerfile `USER` declarations. `baseline` uses balanced policy checks and returns failure only for new findings; it requires an existing baseline.

Run all enabled checks:

```bash
reposentinel scan .
```

Run built-in policy checks for GitHub Actions workflows, Dockerfiles, Kubernetes workload manifests, and Terraform files (including initial AWS, Azure, and GCP ingress, storage-encryption, and public-access checks) only:

```bash
reposentinel scan . --local-only
```

Generate a preview-only patch for workflows missing top-level permissions:

```bash
reposentinel scan . --fix-preview fix-preview.json
```

The artifact contains a unified diff that adds `permissions: {}` (deny-by-default). It does not modify source files and does not guess which scopes the workflow needs; review the workflow and add only required permissions before applying a change.

Findings include rule-specific remediation guidance where a rule has a reviewed recommendation. Guidance is advisory; RepoSentinel does not edit files automatically. Findings include a stable fingerprint derived from the check, rule, path, and line. Duplicate findings with the same identity are collapsed within each scan. SARIF output carries the same identity as a partial fingerprint.

Suppress only an exact finding fingerprint, with a documented reason and expiry, in `.reposentinel.toml`:

```toml
[[suppressions]]
fingerprint = "<64-character SHA-256 fingerprint from the JSON report>"
reason = "Temporary exception approved in change review."
expires = "2027-01-31"
```

Expired suppressions do not hide findings and are reported. Entries that no longer match a finding are reported as stale. Review suppression changes like code changes; the mechanism is not a substitute for security approval.

Generate a CycloneDX 1.5 SBOM from supported Python, npm, pnpm, Yarn, Cargo, and Go dependency files:

```bash
reposentinel scan . --sbom-output sbom.cdx.json
```

Supported Python inputs include requirements text files, PEP 621 dependencies in `pyproject.toml`, Poetry/uv/PDM lockfiles, and `Pipfile.lock`; npm versions come from `package-lock.json` entries. Exact versions are used when available. The generated document is validated against the official CycloneDX 1.5 JSON schema before it is written. This is a manifest-derived inventory, not a scan of installed packages. Unsupported requirement lines are skipped.

Create a baseline from current actionable findings, then fail only when new findings appear:

```bash
reposentinel scan . --update-baseline .reposentinel-baseline.json
reposentinel scan . --baseline .reposentinel-baseline.json --fail-on-new
```

Baselines contain sorted SHA-256 finding fingerprints and a format version. Informational and suppressed findings are excluded. Fingerprints no longer present in the scan are reported as stale. SARIF marks matched findings as unchanged and unmatched findings as new. Review baseline changes in pull requests; baseline files are not cryptographically signed and must not be treated as trusted attestations. The regression-only option requires an existing baseline.

Scan an explicitly named container image with Trivy (repeat `--image` for multiple images):

```bash
reposentinel scan . --image ghcr.io/example/service:1.2.3
```

Image scanning is opt-in and may contact the configured image registry and Trivy vulnerability database. RepoSentinel does not automatically pull every image referenced by Dockerfiles. If Trivy is unavailable, the check is reported as skipped, not passed.

Emit GitHub Actions annotations for new findings (suppressed and baseline-matched findings are skipped):

```bash
reposentinel scan . --github-annotations
```

The repository security workflow enables this option so built-in policy findings appear as workflow annotations. Annotation fields and messages are escaped before emission. The workflow also runs weekly at 03:17 UTC on Mondays and can be started manually from GitHub Actions.

Generate a self-contained HTML report:

```bash
reposentinel scan . --format html --output reposentinel-report.html
```

The HTML report escapes finding-controlled content and uses a restrictive Content Security Policy. It is a static artifact, not a hosted dashboard or persistent scan-history service.

Export normalized findings as JSON:

```bash
reposentinel scan . --format json --output report.json
```

The future service API contract is in `openapi.yaml` (OpenAPI 3.1). It accepts registered repository IDs rather than arbitrary filesystem paths or clone URLs. The API is not deployed; authentication, authorization, worker isolation, and storage controls remain future implementation work.

Generate a scoped JSON security evidence bundle:

```bash
reposentinel scan . --evidence-output evidence.json
```

The bundle contains the selected check statuses, internal RepoSentinel control evidence (assessed, findings detected, not assessed, or not applicable), normalized findings, risk summary, scope limitations, and a SHA-256 digest. These internal IDs are not mappings to CIS, NIST, ISO, or another external framework. The digest is not a signature. No regulatory framework mapping is claimed; framework-specific evidence requires separately validated control mappings.

Opt in to local AI explanations with Ollama:

```bash
reposentinel scan . --explain-with-ollama --ollama-model qwen2.5:3b
```

Ollama must already be running locally and the model must be installed. The feature is disabled unless requested, rejects non-loopback URLs, and sends only normalized finding metadata (not source files). Explanations are generated by an untrusted model and must be reviewed before acting. This option can make a local HTTP request to Ollama; it does not contact a hosted AI provider.

## Security trend analytics

Save JSON reports from successive scans, then compare them with a trend summary that includes the current scan:

```bash
reposentinel scan . --format json --output scan-2026-01.json
reposentinel scan . --format json --output scan-2026-02.json
reposentinel scan . --trend-input scan-2026-01.json --trend-input scan-2026-02.json --trend-output trend.json
```

Trend inputs must be current RepoSentinel JSON reports with timezone-aware `scanned_at` timestamps. The trend report sorts snapshots chronologically and calculates changes in actionable finding count and observed-risk index. Use comparable scanner coverage, configuration, and policy profiles; a lower trend value is not proof of security. Input reports are limited to 10 MB each and are treated as untrusted JSON.

## Slack notifications

Slack notifications are disabled by default. Store a Slack incoming-webhook URL in the environment variable `REPOSENTINEL_SLACK_WEBHOOK` (prefer a CI secret), then opt in explicitly:

```bash
reposentinel scan . --notify-slack
```

The URL must use HTTPS and the `hooks.slack.com/services/...` endpoint. Redirects are rejected. The message contains only aggregate finding counts, the observed-risk index, and the scan timestamp; it does not include finding messages, paths, or the local repository target. This sends scan metadata to Slack only when explicitly enabled. Never commit or paste the webhook URL into reports or issues.

For GitHub Actions failure alerts, configure the repository Actions secret `REPOSENTINEL_SLACK_WEBHOOK`. The Python CI and RepoSentinel Security Gate workflows then send a minimal run-link notification for main-branch failures. The notification jobs do not run on pull requests, use read-only repository permissions, and skip cleanly when the secret is absent. The secret is never written to logs.

## OSV vulnerability intelligence

Install Google's OSV-Scanner v2 and ensure the `osv-scanner` executable is on PATH. RepoSentinel automatically runs it when present unless disabled in `.reposentinel.toml`:

```toml
[checks]
osv_scanner = false
```

The scanner is invoked with JSON output and recursive source scanning. Its results are normalized into RepoSentinel findings, including advisory identifiers, package/version/ecosystem, severity where supplied, lockfile path (only when inside the scanned target), and fixed-version guidance when present. OSV-Scanner supports multiple ecosystems and lockfile types beyond the built-in Python/npm audit checks. It queries the OSV vulnerability service; dependency metadata is sent to the configured OSV service as part of vulnerability matching. Do not enable it where that network/data-sharing behavior is prohibited. Missing binaries are reported as skipped, and malformed reports or scanner errors are not treated as a clean scan.

Official OSV-Scanner documentation: https://google.github.io/osv-scanner/usage/ and https://google.github.io/osv-scanner/output/.

In GitHub Actions, the blocking OSV job scans the application runtime dependency manifest (`requirements.txt`). A separate advisory-only OSV job scans the pinned CI scanner toolchain in `requirements-security.txt`; findings remain visible in GitHub Code Scanning but do not silently block application builds while upstream scanner dependency pins are being remediated. Review the open [scanner-toolchain advisory issue](https://github.com/ZeroFluxAI/RepoSentinel/issues/12). This distinction does not mean the toolchain advisories are harmless.

## Exit codes

- `0`: no actionable findings were reported (informational notes may still be present).
- `1`: one or more actionable findings were reported.
- `2`: invalid target or execution/configuration error.

Optional tools that are not installed are reported as skipped. A skipped check is not a pass. Gitleaks and pip-audit JSON results are normalized into individual findings. Gitleaks secret values and matched text are intentionally omitted from RepoSentinel reports. Optional scanner diagnostics are withheld when they could disclose sensitive output.


Generate an SPDX 2.3 JSON inventory from the same supported dependency manifests:

```bash
reposentinel scan . --local-only --spdx-output reposentinel.spdx.json
```

SPDX output inventories the same supported Python, JavaScript, Go, and Rust manifests and lockfiles. It does not claim to resolve every transitive dependency or identify licenses that are not declared in source metadata.

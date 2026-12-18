# RepoSentinel

**Pre-publish security checks for AI-assisted and vibe-coded projects.**

RepoSentinel helps solo builders and development teams check projects before publishing to GitHub, deploying, or sharing them. It combines built-in policy and API credential checks with industry-standard scanners, then explains findings with file locations and safe remediation guidance.

## What it checks

- **API keys and secrets:** A built-in, offline pattern scanner checks source code, frontend files, configuration, and environment files for provider-shaped API credentials and high-entropy credential assignments. It reports file and line locations without exposing secret values. Gitleaks separately scans the working tree and, when the target is a Git repository, commit history for accidentally committed credentials. See the [pre-publish guide for AI-assisted projects](docs/VIBE_CODER_GUIDE.md). Gitleaks JSON is normalized into individual findings with file and line locations. Secret values and matched text are never copied into RepoSentinel findings.
- **Application-code checks:** A built-in fast pass flags recognizable SQL string interpolation, unsafe HTML rendering sinks, shell-enabled command execution, and request-controlled outbound URLs. These are review signals, not proof of exploitability; multiline flows and language-specific semantics require Semgrep or deeper review.
- **Static analysis:** Semgrep runs configurable community rules against source code and normalizes its JSON findings.
- **Dependencies:** pip-audit checks every root-level `requirements*.txt` file; npm audit checks JavaScript dependencies when `package-lock.json` is present; optional OSV-Scanner v2 adds cross-ecosystem vulnerability intelligence from supported manifests and lockfiles, including Bun `bun.lock`. Missing tools and non-applicable package managers are reported explicitly. Built-in npm lockfile checks compare direct dependency declarations with `package.json` and flag package tarballs resolved over unencrypted HTTP.
- **Kubernetes policy:** Built-in checks flag privileged containers, enabled/default privilege escalation, writable root filesystems, host namespaces, hostPath mounts, and containers without an explicit non-root setting.
- **Terraform policy:** Structural HCL checks flag public S3 ACLs or disabled S3 Block Public Access controls, internet-exposed SSH/RDP or all-protocol security-group ingress, wildcard AWS IAM grants, public RDS instances, unencrypted RDS/EBS storage, and explicitly assigned public EC2 IPs. Initial AWS, Azure, and GCP rules cover public ingress, selected storage/database encryption and access controls, and public instance IPs. This is not full cloud compliance coverage.
- **Container build policy:** Built-in Dockerfile checks flag explicit root users, unpinned/latest base images, and remote `ADD` instructions.
- **Workflow policy:** RepoSentinel safely parses GitHub Actions workflow YAML, rejects duplicate mapping keys, and checks explicit top-level permissions, invalid permission levels, workflow- and job-level write-all permissions, duplicate YAML keys, malformed workflow YAML, and external action/reusable-workflow references that are not pinned to full commit SHAs.
- **Policy profiles:** `balanced` is the default; `strict` raises selected workflow/container policy severities; `baseline` runs regression-only checks against a required baseline file.
- **Baselines:** Create deterministic JSON baselines and run regression-only scans with the `--baseline` and `--fail-on-new` options; malformed or unsupported baselines fail closed; stale entries are reported. SARIF records new versus unchanged findings. Baselines are reviewable files, not signed attestations.
- **Scheduled scans:** The security workflow runs on pushes, pull requests, manual dispatch, and a weekly UTC schedule. It uploads RepoSentinel and Semgrep SARIF through a separate least-privilege job.
- **Container image scanning:** Explicit `--image` references are scanned with Trivy when installed. Image scanning is opt-in; RepoSentinel does not pull every image referenced by Dockerfiles automatically.
- **GitHub Actions annotations:** `--github-annotations` emits escaped warning/error/notice annotations for new findings; suppressed and baseline-matched findings are omitted. The security workflow enables these annotations.
- **Risk-candidate annotations:** `--github-annotations` also emits escaped, file-scoped priority annotations for new evidence-backed risk candidates. Candidates supported only by baseline findings are omitted; shared-file correlation and heuristic scores are explicitly described as non-proof.
- **Fix previews:** `--fix-preview` writes separate JSON patch previews for missing top-level GitHub Actions permissions. It never edits source files and uses an empty permissions mapping so maintainers must add only required scopes.
- **Remediation guidance:** Findings include rule-specific defensive fix guidance in text, JSON, and SARIF reports. Guidance is advisory and does not automatically modify repository files.
- **Finding suppressions:** Exact-fingerprint suppressions require a reason and ISO expiry date. Expired entries never hide findings; stale entries are reported. Suppression state is preserved in JSON and SARIF output.
- **Static HTML reports:** Generate a self-contained, escaped HTML report with a restrictive Content Security Policy; no external scripts or assets are loaded.
- **Reports and SBOM:** Findings can be written as JSON or SARIF, with stable SHA-256 fingerprints and duplicate-finding suppression. Generate CycloneDX 1.5 and SPDX 2.3 inventories from Python, npm, Bun, pnpm, Yarn, Cargo, and Go dependency files with `--sbom-output` / `--spdx-output`; it is validated against the official CycloneDX 1.5 JSON schema and reflects declared/locked manifests, not installed runtime packages or transitive Python resolution.

- **Observed-risk index:** JSON and HTML reports include a deterministic 0–100 heuristic based on unsuppressed finding severities. Critical/high/warning/low findings contribute 40/25/10/3 points, capped at 100; informational and suppressed findings contribute zero. Baseline-matched findings remain included because they still exist. This is a triage aid, not a probability, compliance result, or proof of security. When scanner coverage is incomplete or intentionally limited, reports explicitly mark the risk assessment inconclusive; a zero score must not be read as low risk.

- **Internal security review:** See [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) for documented controls and residual risks; it is not an independent audit.
- **Release readiness:** See [docs/RELEASE_READINESS.md](docs/RELEASE_READINESS.md) for verified checks and outstanding blockers; the project is not independently release-approved.
- **Operational runbook:** Review [docs/OPERATIONS.md](docs/OPERATIONS.md) for CI monitoring, failed-scan triage, finding handling, report retention, and release operations.
- **Release automation:** Version tags trigger a test-and-lint gated build of wheel and source distributions. The build job generates signed SLSA provenance; a separate write-scoped job verifies the attestations before publishing artifacts to a GitHub Release. The workflow does not publish to PyPI. See [release procedure](docs/RELEASING.md).

- **Security evidence export:** `--evidence-output evidence.json` writes a versioned JSON bundle with scan scope, internal control evidence states, check status, findings, risk summary, explicit limitations, and an SHA-256 integrity digest. It is not signed, does not map controls to a regulatory framework, and is not a compliance certification.

- **Opt-in local AI explanations:** `--explain-with-ollama` sends only normalized finding metadata (not repository source files) to an Ollama service on loopback. Remote hosts and HTTPS endpoints are rejected. Choose an installed model with `--ollama-model`; explanations are untrusted suggestions and require human review. The feature makes no AI network request unless explicitly enabled.

- **Security trend analytics:** every scan JSON includes a timezone-aware timestamp. Supply prior JSON reports with repeated `--trend-input` flags and write a local trend summary with `--trend-output`; it compares actionable counts and observed-risk indices while warning that scanner coverage must remain comparable.

- **Opt-in Slack notifications:** `--notify-slack` sends only aggregate counts, the observed-risk index, and scan timestamp to a validated Slack incoming webhook. It sends no finding text, paths, or repository target; the webhook is read from `REPOSENTINEL_SLACK_WEBHOOK` and is never printed. Candidate counts and highest candidate priority are included as aggregate metrics only; no candidate paths, titles, or evidence are sent.

> A clean scan is not proof that a repository is secure. Scanner coverage, rule quality, configuration, and false negatives all matter. Review findings in context.

## Browser dashboard

RepoSentinel includes an optional local web dashboard. Install the package and start it with:

```bash
python -m pip install -e ".[dev]"
reposentinel-web
```

Then open http://127.0.0.1:8765. The interface runs on your computer and calls the existing Python scanner. Full available scanner coverage is the default; enable **Quick scan — built-in checks only** only when you intentionally want a limited policy-only pass. Every report summarizes completed, skipped, partial, failed, and non-applicable checks; missing engines cannot silently appear as a clean scan. It can scan local folders or public GitHub repositories; private repositories can be scanned with a fine-grained token limited to read-only Contents access. GitHub archives are downloaded to a temporary local folder and removed after scanning. The server binds to loopback only. See [the web application guide](docs/WEB_APP.md) for usage and security boundaries.

## Quick start

Requirements: Python 3.10+. Built-in API credential and policy checks work without external scanners. For broader coverage, install Gitleaks, Semgrep, pip-audit, npm, and OSV-Scanner v2.

```bash
python -m pip install -e ".[dev]"
reposentinel scan .
```

Run only the built-in policy checks:

```bash
reposentinel scan . --local-only
```

Write a JSON report:

```bash
reposentinel scan . --format json --output reposentinel-report.json
```

Generate a CycloneDX SBOM alongside a scan:

```bash
reposentinel scan . --sbom-output sbom.cdx.json
```

The SBOM includes exact Python versions only when requirements are pinned with `==`, and package versions from supported lockfiles. Go `go.sum` entries are module-version inventory, not reachability analysis. Unsupported or invalid entries are not inferred; inspect source manifests when completeness matters.

The command returns exit code 1 when actionable findings are reported, 0 when only informational notes or no findings are reported, and 2 for execution/configuration errors.

## GitHub Actions

The Python CI workflow tests Python 3.10–3.12, checks lint, builds wheel/source distributions, installs the wheel, and smoke-tests the CLI. The security workflow in .github/workflows/security.yml runs on pushes and pull requests and invokes the pinned official OSV-Scanner reusable workflow: application runtime dependencies are blocking, while scanner-toolchain advisories remain visible in a separate advisory-only job pending upstream remediation. Repository analysis runs with contents: read only. SARIF upload and Gitleaks run in separate jobs with security-events: write; those jobs do not install or execute the repository package. Code scanning availability depends on repository plan and settings.

## Configuration

RepoSentinel uses .reposentinel.toml at the repository root. Missing configuration is allowed; defaults are conservative.

## API and service architecture

A local SQLite metadata layer now supports tenant-scoped repository registration, idempotent scan requests, atomic worker claims, and guarded scan lifecycle transitions. It stores scan metadata and summaries only; it does not store source code or execute scans.

A versioned OpenAPI 3.1 contract is defined in `openapi.yaml`. The optional loopback-only browser interface supports local folders and GitHub repository snapshots, invokes the existing scanner locally, and provides adaptive dark/light themes. Remote API authentication, isolated workers, and production storage remain deferred. See `docs/ARCHITECTURE.md` and `docs/WEB_APP.md` for architecture and security boundaries.

## Project status

Pre-1.0 development build. Automated CI, Windows dashboard smoke tests, package-build checks, and external repository validation are passing on the active feature branch. Stable release approval is still pending independent security review, scanner-toolchain advisory remediation, repository governance, end-to-end release validation, and local user acceptance. See [the release readiness checklist](docs/RELEASE_READINESS.md) and [engineering roadmap](docs/ROADMAP.md). This project is a defensive developer tool, not a complete security audit or compliance certification.

## Security

Please do not commit real credentials, private keys, or production data into this repository. See SECURITY.md for responsible disclosure guidance.

## License

MIT. See LICENSE.

# RepoSentinel

**Automated DevSecOps security checks for GitHub repositories.**

RepoSentinel is an open-source security gate that combines lightweight Python checks with industry-standard scanners. It is designed to help developers detect risky patterns early and produce machine-readable findings.

## What it checks

- **Secrets:** Gitleaks scans repository files for accidentally committed credentials. Gitleaks JSON is normalized into individual findings with file and line locations. Secret values and matched text are never copied into RepoSentinel findings.
- **Static analysis:** Semgrep runs configurable community rules against source code and normalizes its JSON findings.
- **Dependencies:** pip-audit checks Python dependencies for known published vulnerabilities when a requirements.txt file is present.
- **Workflow policy:** RepoSentinel safely parses GitHub Actions workflow YAML, rejects duplicate mapping keys, and checks explicit top-level permissions, broad write-all permissions, and malformed workflow YAML.
- **Reports:** Findings can be written as JSON or SARIF, with stable SHA-256 fingerprints and duplicate-finding suppression.

> A clean scan is not proof that a repository is secure. Scanner coverage, rule quality, configuration, and false negatives all matter. Review findings in context.

## Quick start

Requirements: Python 3.10+ and (optionally) the external tools Gitleaks, Semgrep, and pip-audit.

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

The command returns exit code 1 when configured checks report findings, 0 when no findings are reported, and 2 for execution/configuration errors.

## GitHub Actions

The workflow in .github/workflows/security.yml runs on pushes and pull requests. It uses read-only repository permissions for scanning and grants security-events: write only to the SARIF upload job. Code scanning availability depends on repository plan and settings.

## Configuration

RepoSentinel uses .reposentinel.toml at the repository root. Missing configuration is allowed; defaults are conservative.

## Project status

Initial development release. This project is a defensive developer tool, not a complete security audit or compliance certification.

## Security

Please do not commit real credentials, private keys, or production data into this repository. See SECURITY.md for responsible disclosure guidance.

## License

MIT. See LICENSE.

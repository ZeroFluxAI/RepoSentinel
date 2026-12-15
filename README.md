# RepoSentinel

**Automated DevSecOps security checks for GitHub repositories.**

RepoSentinel is an open-source security gate that combines lightweight Python checks with industry-standard scanners. It is designed to help developers detect risky patterns early and produce machine-readable findings.

## What it checks

- **Secrets:** Gitleaks scans tracked repository content for accidentally committed credentials.
- **Static analysis:** Semgrep runs configurable community rules against source code.
- **Dependencies:** pip-audit checks Python dependencies for known published vulnerabilities.
- **Local policy checks:** RepoSentinel checks for common repository hygiene issues such as missing security documentation and unsafe workflow permissions.
- **Reports:** Findings are written as JSON; supported scanner SARIF output can be uploaded by GitHub Actions.

> A clean scan is not proof that a repository is secure. Scanner coverage, rule quality, configuration, and false negatives all matter. Review findings in context.

## Quick start

Requirements: Python 3.10+ and (optionally) the external tools Gitleaks, Semgrep, and pip-audit.

```bash
python -m pip install -e ".[dev]"
reposentinel scan .
```

Run only the local policy checks:

```bash
reposentinel scan . --local-only
```

Write a JSON report:

```bash
reposentinel scan . --format json --output reposentinel-report.json
```

The command returns exit code `1` when configured checks report findings, `0` when no findings are reported, and `2` for execution/configuration errors.

## GitHub Actions

The workflow in `.github/workflows/security.yml` runs on pushes and pull requests. It uses read-only repository permissions for scanning and uploads SARIF when the repository's GitHub plan and settings support code scanning.

## Configuration

RepoSentinel uses `.reposentinel.toml` at the repository root. Missing configuration is allowed; defaults are conservative.

## Project status

Initial development release. This project is a defensive developer tool, not a complete security audit or compliance certification.

## Security

Please do not commit real credentials, private keys, or production data into this repository. See [SECURITY.md](SECURITY.md) for responsible disclosure guidance.

## License

MIT. See [LICENSE](LICENSE).

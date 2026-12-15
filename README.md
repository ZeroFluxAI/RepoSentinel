# RepoSentinel

**Automated DevSecOps security checks for GitHub repositories.**

RepoSentinel is an open-source security gate that combines lightweight Python checks with industry-standard scanners. It is designed to help developers detect risky patterns early and produce machine-readable findings.

## What it checks

- **Secrets:** Gitleaks scans the working tree and, when the target is a Git repository, commit history for accidentally committed credentials. Gitleaks JSON is normalized into individual findings with file and line locations. Secret values and matched text are never copied into RepoSentinel findings.
- **Static analysis:** Semgrep runs configurable community rules against source code and normalizes its JSON findings.
- **Dependencies:** pip-audit checks Python dependencies from `requirements.txt`; npm audit checks JavaScript dependencies when `package-lock.json` is present.
- **Kubernetes policy:** Built-in checks flag privileged containers, enabled/default privilege escalation, writable root filesystems, host namespaces, hostPath mounts, and containers without an explicit non-root setting.
- **Terraform policy:** Structural HCL checks flag public S3 ACLs, internet-exposed SSH/RDP or all-protocol security-group ingress, wildcard AWS IAM grants, and explicitly assigned public EC2 IPs. This is an initial AWS-focused ruleset, not full cloud compliance coverage.\n- **Container build policy:** Built-in Dockerfile checks flag explicit root users, unpinned/latest base images, and remote `ADD` instructions.
- **Workflow policy:** RepoSentinel safely parses GitHub Actions workflow YAML, rejects duplicate mapping keys, and checks explicit top-level permissions, invalid permission levels, workflow- and job-level write-all permissions, duplicate YAML keys, and malformed workflow YAML.
- **Reports and SBOM:** Findings can be written as JSON or SARIF, with stable SHA-256 fingerprints and duplicate-finding suppression. Generate a CycloneDX 1.5 inventory from `requirements.txt` and npm `package-lock.json` with `--sbom-output`; it reflects declared/locked manifests, not installed runtime packages or transitive Python resolution.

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

Generate a CycloneDX SBOM alongside a scan:\n\n```bash\nreposentinel scan . --sbom-output sbom.cdx.json
```

The SBOM includes exact Python versions only when requirements are pinned with `==`, and package versions from npm lockfile entries. Unsupported or invalid requirement lines are skipped; inspect the source manifests when completeness matters.\n\nGenerate a CycloneDX SBOM alongside a scan:

```bash
reposentinel scan . --sbom-output sbom.cdx.json
```

The inventory uses exact Python versions only for `==` pins and npm versions from lockfile entries. It is manifest-derived, not an installed-environment inventory; unsupported requirement lines are skipped.

The command returns exit code 1 when actionable findings are reported, 0 when only informational notes or no findings are reported, and 2 for execution/configuration errors.

## GitHub Actions

The workflow in .github/workflows/security.yml runs on pushes and pull requests. Repository analysis runs with contents: read only. SARIF upload and Gitleaks run in separate jobs with security-events: write; those jobs do not install or execute the repository package. Code scanning availability depends on repository plan and settings.

## Configuration

RepoSentinel uses .reposentinel.toml at the repository root. Missing configuration is allowed; defaults are conservative.

## Project status

Initial development release. See [the engineering roadmap](docs/ROADMAP.md) for shipped capabilities and remaining phases. This project is a defensive developer tool, not a complete security audit or compliance certification.

## Security

Please do not commit real credentials, private keys, or production data into this repository. See SECURITY.md for responsible disclosure guidance.

## License

MIT. See LICENSE.

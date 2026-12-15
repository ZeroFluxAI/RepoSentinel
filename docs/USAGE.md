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

When the target is a Git repository, RepoSentinel also runs Gitleaks against commit history. Shallow clones are reported as partial coverage; fetch the full history for a complete scan. This history check can be disabled with `gitleaks_history = false` under `[checks]` in `.reposentinel.toml`.

## Commands

Run all enabled checks:

```bash
reposentinel scan .
```

Run built-in policy checks for GitHub Actions workflows, Dockerfiles, and Kubernetes workload manifests only:

```bash
reposentinel scan . --local-only
```

Findings include a stable fingerprint derived from the check, rule, path, and line. Duplicate findings with the same identity are collapsed within each scan. SARIF output carries the same identity as a partial fingerprint.

Export normalized findings as JSON:

```bash
reposentinel scan . --format json --output report.json
```

## Exit codes

- `0`: no actionable findings were reported (informational notes may still be present).
- `1`: one or more actionable findings were reported.
- `2`: invalid target or execution/configuration error.

Optional tools that are not installed are reported as skipped. A skipped check is not a pass. Gitleaks and pip-audit JSON results are normalized into individual findings. Gitleaks secret values and matched text are intentionally omitted from RepoSentinel reports. Optional scanner diagnostics are withheld when they could disclose sensitive output.

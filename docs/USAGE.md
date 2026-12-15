# Usage

## Install

```bash
python -m pip install -e .
```

Optional scanners must be installed separately and available on PATH:

- Gitleaks
- Semgrep
- pip-audit (used when the target contains `requirements.txt`)

## Commands

Run all enabled checks:

```bash
reposentinel scan .
```

Run the built-in workflow policy check only:

```bash
reposentinel scan . --local-only
```

Export normalized findings as JSON:

```bash
reposentinel scan . --format json --output report.json
```

## Exit codes

- `0`: no normalized findings were reported.
- `1`: one or more findings were reported.
- `2`: invalid target or execution/configuration error.

Optional tools that are not installed are reported as skipped. A skipped check is not a pass. The first release reports a summary finding for Gitleaks and pip-audit; consult the corresponding CI scanner output for detailed findings.

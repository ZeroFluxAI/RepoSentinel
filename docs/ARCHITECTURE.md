# Architecture

RepoSentinel is a local-first DevSecOps scanner with a small CLI and adapter-based scan engine.

## Runtime layers

1. **CLI** parses arguments, runs a scan, and renders text, JSON, or SARIF.
2. **Configuration** merges conservative defaults with optional `.reposentinel.toml` settings.
3. **Built-in policy checks** inspect GitHub Actions YAML, Dockerfiles, and Kubernetes workload manifests without executing repository code.
4. **Scanner adapters** invoke Gitleaks, Semgrep, pip-audit, and npm audit with fixed argument arrays and normalize their JSON output.
5. **Finding model** assigns stable SHA-256 fingerprints, removes duplicate finding identities, and preserves redaction boundaries.
6. **Report layer** serializes normalized findings to JSON or SARIF, including SARIF partial fingerprints.

Optional tools are detected from PATH. Missing tools are marked as skipped, not passed. Gitleaks scans both the working tree and Git history when the target is a Git repository. npm audit is enabled when a package-lock.json is present; pip-audit uses requirements.txt.

## Trust boundaries

- The target repository and all scanner output are untrusted input.
- RepoSentinel does not import or execute project source files.
- External scanner commands use fixed argument arrays; no shell command strings are constructed.
- Gitleaks secret values and matched text are never copied into normalized findings.
- Informational notes do not fail the CLI security gate; low, warning, high, and critical findings do.
- CI repository analysis runs with contents: read. Write-capable SARIF upload and Gitleaks jobs are isolated from package installation and project-code execution.

## Known limitations

- Dockerfile checks currently inspect root-level Dockerfile naming patterns.
- Kubernetes policy checks target common workload kinds and selected pod security settings; they are not a full Kubernetes admission-policy engine.
- Dependency coverage depends on the available lock/requirements files and external scanner versions.
- A clean scan cannot prove that a repository is secure.

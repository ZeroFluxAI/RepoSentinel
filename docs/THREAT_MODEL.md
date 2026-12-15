# Threat Model

## Assets

- Source code and repository metadata being scanned.
- Scan reports, which may contain file paths and security-relevant snippets from third-party tools.
- GitHub workflow permissions and any credentials made available to CI.

## Trust boundaries and threats

| Threat | Mitigation | Remaining limitation |
|---|---|---|
| Malicious repository content | Do not import or execute scanned project code; use fixed subprocess argument arrays | External scanners parse untrusted files and may have their own vulnerabilities |
| Command injection through filenames | Do not build shell command strings or interpolate paths into a shell | Keep external scanner versions updated |
| Accidental secret disclosure in logs | Gitleaks is configured to redact detected secrets; avoid printing raw scanner output | Other scanners or CI logs may still expose sensitive context |
| Over-privileged CI token or untrusted PR exfiltration | Analysis runs with contents: read only; SARIF upload and Gitleaks run in separate write-enabled jobs that do not install or execute the repository package | Third-party GitHub Actions and scanner vulnerabilities remain in scope |
| False negatives and false positives | Multiple independent scanners and human review | No scanner can prove absence of vulnerabilities |

## Safe operation

- Run on repositories you own or are authorized to assess.
- Do not add production secrets to test fixtures.
- Review CI workflow changes before enabling them on sensitive repositories.
- Keep write-capable jobs free of project dependency installation and project-code execution.
- Treat uploaded SARIF artifacts as untrusted data and upload them without executing their contents.
- Keep dependencies and GitHub Actions updated.
- Treat reports as sensitive internal information.
- Do not interpret a clean scan as proof of security.

## Out of scope

The initial release does not perform dynamic application testing, exploit validation, cloud posture assessment, malware detonation, or compliance certification.

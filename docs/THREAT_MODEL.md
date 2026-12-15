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


## Additional controls introduced in later milestones

| Threat | Mitigation | Remaining limitation |
|---|---|---|
| Mutable GitHub Actions tags | Workflow policy flags external actions/reusable workflows not pinned to a full 40-character commit SHA; this repository's own workflows are pinned | Pin updates still require a reviewed process; provenance verification is not implemented |
| Malicious or unavailable container image registry | Image scans are explicit opt-in, validate image references, use fixed Trivy arguments without a shell, apply a timeout, and withhold raw diagnostics | Trivy may contact registries and update its vulnerability database; local CLI network egress is not sandboxed |
| Vulnerability report data causing secret leakage | Trivy findings normalize identifiers, package versions, and remediation data rather than dumping raw reports | Treat generated reports as sensitive; third-party tool output remains untrusted |
| Suppression abuse | Suppressions match exact fingerprints, require reasons and expiry, and expired/stale entries remain visible | A reviewed repository change can still add an inappropriate suppression; require code-owner/security review |
| Baseline poisoning | Versioned schema, exact SHA-256 fingerprints, malformed-file rejection, and stale-entry reporting | Baselines are not signed; review baseline changes and protect the file with repository rules |
| Unsafe automatic remediation | Fix previews are separate artifacts, currently limited to adding a deny-by-default workflow permissions mapping; source files are never modified | Maintainers must review workflow behavior and add the minimal required permissions |
| Cross-tenant scan metadata access | SQLite job store queries are tenant-scoped, audit events are append-only, and scan claims/transitions are transactional | The store is a local foundation only; API authentication, authorization middleware, production isolation, and audit logging are not implemented |
| Unsafe repository checkout or code execution in a future service | Architecture contract prohibits arbitrary paths/URLs and execution of repository build scripts | HTTP service and isolated worker controls are not deployed; do not expose the API publicly |

| Unintended disclosure to AI providers | AI explanations are disabled by default, restricted to loopback Ollama endpoints, and transmit only normalized finding metadata | Local model processes and generated explanations remain untrusted; findings may still contain sensitive repository metadata, and users must review explanations before acting |

| Unintended disclosure through notifications | Slack notifications are disabled by default, require an environment-held webhook, validate the Slack HTTPS host/path, reject redirects, and transmit aggregate counts/risk/timestamp only | Scan metadata is still disclosed to Slack when explicitly enabled; protect the webhook secret and Slack workspace access |

| Slack workflow-failure alerts | Main-branch CI/security failure jobs run only outside pull requests, use read-only repository permissions, send only repository/run links, and skip when the optional secret is absent | A configured Slack webhook receives workflow metadata; maintainers must protect and rotate the secret |

| Dependency vulnerability intelligence | Optional OSV-Scanner v2 integration normalizes structured JSON; CI uses the pinned official reusable workflow and uploads SARIF | OSV matching sends dependency metadata to OSV.dev; lockfile coverage varies by ecosystem and missing scanner execution is not a clean result |

## Container image scanning boundary

Trivy image scanning runs only when a caller explicitly supplies one or more image references. It does not automatically pull images referenced by Dockerfiles. The scan may access a registry and Trivy's vulnerability database; operators should use approved registries, pinned image digests, and controlled egress in CI.

## Service boundary status

The OpenAPI document and local SQLite job lifecycle are foundations, not a production service. Do not treat tenant IDs passed to the local store as authentication. Before deployment, implement identity verification, repository-level authorization, audit events, isolated workers, secret/credential handling, storage protection, quotas, and retention.

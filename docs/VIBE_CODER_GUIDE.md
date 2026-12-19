# Pre-publish security guide for AI-assisted projects

RepoSentinel is intended to help builders review AI-generated and manually written code before they publish a repository, deploy an application, or share a project.

## Recommended workflow

1. Run a full scan, not Quick scan, before publishing.
2. Resolve critical and high findings first.
3. Review API key and secret findings in source, frontend bundles, configuration, and environment files.
4. Rotate any credential that may have been committed or exposed. Removing it from the current file does not remove it from Git history or make an exposed key safe.
5. Confirm that real environment files are excluded from version control. Commit a placeholder-only `.env.example` instead.
6. Review dependency vulnerabilities, authentication and authorization logic, database access rules, CORS, file uploads, debug endpoints, deployment settings, and cloud permissions. RepoSentinel’s built-in appsec-code checks are only a first-pass aid for selected injection patterns.
7. Re-scan after fixes and inspect the coverage section. Do not publish based on a zero-finding result if important scanners were skipped.

## API key and secret detection

The built-in `api-secrets` check works without installing Gitleaks. It scans supported text source/configuration files (including `.env`, `.pem`, and `.key` files) for selected provider token formats, compact JWTs, private-key PEM markers, and credential-like assignments. Current provider-shaped patterns include OpenAI, Anthropic, Groq, Hugging Face, Pinecone, Stripe, GitHub, GitLab, Shopify, Slack, Google API/OAuth, AWS access-key IDs, SendGrid, Resend, npm, DigitalOcean, and webhook signing secrets. It excludes common generated/dependency directories and avoids putting matched secret values in findings.

Gitleaks adds a broader independently maintained detection engine and can scan Git history. Install and enable it for the recommended pre-publish scan.

The built-in patterns are intentionally high-signal, not exhaustive. They can miss custom token formats, encoded or split secrets, values assembled at runtime, secrets stored in binary assets, and credentials outside supported text files. They can also flag test credentials or unusual generated values. Review each result in context.

## Frontend exposure

Treat every value shipped to browser code as public. A key embedded in JavaScript, HTML, mobile application bundles, or a public configuration endpoint can be extracted by users. Keep privileged provider credentials on a trusted server and expose only restricted, purpose-built endpoints to clients. Use provider-side restrictions and quotas for any key designed to be public.

## If a real key was exposed

- Revoke or rotate it with the provider immediately.
- Check provider usage and billing/audit logs for unexpected activity.
- Remove the credential from current source and replace it with environment-based configuration or a managed secret store.
- Review Git history and any forks, build artifacts, logs, screenshots, and deployment output where the value may have spread.
- Do not assume a history rewrite alone invalidates an exposed credential.

## Scope and limitations

RepoSentinel is a defensive pre-publication aid, not a guarantee that code is safe, a penetration test, or a compliance certification. Static pattern checks cannot prove that an application has no vulnerabilities. Full scans depend on external scanner availability, supported file types, network access for advisory data, and the quality of scanner rules. Always review authentication, authorization, business logic, data handling, and deployment behavior before release.

## Application-code checks

The built-in `appsec-code` check is an offline, line-oriented first pass. It currently flags recognizable SQL execution calls using string interpolation or concatenation, unsafe HTML rendering sinks (`innerHTML` and React `dangerouslySetInnerHTML`), shell-enabled or string-based command execution, and outbound HTTP calls that appear to consume request parameters. Findings include a source location and defensive guidance, but do not establish exploitability. The rules can miss multiline data flows, aliases, wrappers, framework-specific behavior, sanitization performed elsewhere, and other vulnerability classes. Use Semgrep and human code review for broader analysis; do not interpret a clean built-in result as proof that application code is safe.

# Security policy

RepoSentinel is an open-source defensive security tool. Please do not publish an unpatched vulnerability, exploit details, credentials, or sensitive repository data in a public issue.

## Supported versions

Security fixes are prioritized for the latest version on the default branch and the latest published GitHub release. Older releases may not receive fixes.

## Reporting a vulnerability

1. Prefer GitHub's **Report a vulnerability** flow under the repository's Security tab when private vulnerability reporting is enabled.
2. If private reporting is unavailable, contact the repository maintainer privately through GitHub before sharing technical details. Do not open a public issue containing exploit instructions or sensitive evidence.
3. Include the affected version or commit, impact, reproducible steps, prerequisites, and a proposed mitigation if known. Remove credentials and personal data from the report.
4. Do not access, alter, or exfiltrate data that does not belong to you; do not disrupt services or conduct testing against third-party systems.

## Response expectations

The maintainer should aim to acknowledge a report within five business days and provide an initial triage update within ten business days. These are targets, not guaranteed service levels. The maintainer should coordinate a fix, assess affected releases, and agree on a responsible disclosure timeline with the reporter.

## Scope and limitations

- This project does not currently operate a paid bug bounty program.
- A report does not authorize testing against infrastructure or repositories that you do not own or have permission to assess.
- Do not send secrets or sensitive customer data through public issues, pull requests, or commit messages.
- The project is not a hosted service and does not currently advertise an on-call security response team.

**Maintainer action before public production use:** confirm that GitHub private vulnerability reporting is enabled, designate an active response owner, and ensure the response route is monitored.

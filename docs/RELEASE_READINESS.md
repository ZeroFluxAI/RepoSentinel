# Release readiness checklist

This checklist records engineering evidence and release blockers. It is not an independent security review and does not certify the project as secure or compliant.

## Engineering verification

- [x] Python CI matrix covers Python 3.10, 3.11, and 3.12.
- [x] Automated tests and Ruff lint pass on commit `65334f33b27753ea8be2063ccc2621a497c3aa22` (143 tests passed in each Python 3.10, 3.11, and 3.12 matrix job; Ruff lint passed).
- [x] RepoSentinel Security Gate passed on revision `f1a43b0e4ffa4699be8ddaceb66ba61b358ab8b6` (repository analysis, Git-history secret scan, and isolated SARIF upload succeeded).
- [x] Workflow actions are pinned to full commit SHAs, use Node 24-compatible releases, and write permissions are isolated by job.
- [x] Evidence, AI explanation, trend analytics, Slack notifications, and observed-risk features disclose their scope and limitations.
- [ ] Exercise the tag-triggered release workflow with a disposable prerelease tag and inspect the produced wheel/source archives.
- [x] Test installation and CLI operation from the built wheel in the read-only CI build job; wheel and source archive checks passed on revision `65334f33b27753ea8be2063ccc2621a497c3aa22`.
- [ ] Add signed build provenance and artifact verification.

## Security and governance

- [x] Document an internal security self-assessment and residual risks in SECURITY_REVIEW.md.
- [ ] Obtain an independent review by a qualified reviewer who did not implement these changes.
- [ ] Enable repository rules requiring the Python CI and security gate checks before merging to the default branch. The GitHub integration could not read the branch-protection API, so this setting remains unverified.
- [ ] Confirm tag protection/release permissions restrict who can create version tags.
- [ ] Define a documented vulnerability disclosure and response owner/process for an actual public release.
- [ ] Review third-party scanner versions, update cadence, and false-positive handling before each release.

## Deferred product boundaries

- [ ] Framework-specific compliance exports require validated mappings to authoritative control requirements; the current evidence bundle is not a compliance report.
- [ ] Additional safe remediation previews require rule-by-rule proof that a patch does not guess application-specific values.
- [ ] Automated failure notifications/monitoring integrations are not implemented.
- [ ] Production API deployment is blocked until authentication, repository authorization, isolated workers, storage protection, retention, quotas, and tenant isolation are implemented and reviewed.
- [ ] Multi-tenant RBAC, authenticated dashboard, and persistent scan history remain future work.

## Release decision

**Current status: not independently release-approved.** Automated checks provide useful evidence but do not replace independent review, repository protection configuration, real release-workflow validation, or production security controls. Do not describe RepoSentinel as a certified compliance product or expose the service foundation as a production API.

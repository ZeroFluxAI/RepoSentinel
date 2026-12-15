# Release readiness checklist

This checklist records engineering evidence and release blockers. It is not an independent security review and does not certify the project as secure or compliant.

## Engineering verification

- [x] Python CI matrix covers Python 3.10, 3.11, and 3.12.
- [x] Automated tests and Ruff lint pass on commit `2448c51446bb0ec182cb8df627e8f53c7b4c1b69` (162 tests passed in each Python 3.10, 3.11, and 3.12 matrix job; Ruff lint passed).
- [x] RepoSentinel Security Gate passed on revision `2448c51446bb0ec182cb8df627e8f53c7b4c1b69` (repository analysis, Git-history secret scan, isolated SARIF upload, and blocking application-runtime OSV scan succeeded). The separate advisory-only toolchain OSV job reports 26 known vulnerabilities across six packages; see issue #12.
- [x] Workflow actions are pinned to full commit SHAs, use Node 24-compatible releases, and write permissions are isolated by job.
- [x] Evidence, AI explanation, trend analytics, Slack notifications, and observed-risk features disclose their scope and limitations.
- [ ] Exercise the tag-triggered release workflow and inspect the produced wheel/source archives plus signed attestations. No tag has been created. A non-publishing workflow-dispatch dry run is now available to test build provenance without creating a release; a real tag-triggered publication still needs owner validation. The workflow performs a blocking OSV runtime scan and verifies the wheel/sdist version matches the requested tag. See [docs/RELEASING.md](RELEASING.md) and [issue #13](https://github.com/ZeroFluxAI/RepoSentinel/issues/13).
- [x] Test installation and CLI operation from the built wheel in the read-only CI build job; wheel and source archive checks passed on revision `2448c51446bb0ec182cb8df627e8f53c7b4c1b69`.
- [x] Add signed SLSA build provenance generation and verify wheel/source attestations before release publication. End-to-end tag-triggered verification remains pending.

## Security and governance

- [x] Document an internal security self-assessment and residual risks in SECURITY_REVIEW.md.
- [ ] Obtain an independent review by a qualified reviewer who did not implement these changes.
- [ ] Enable repository rules requiring the Python CI and security gate checks before merging to the default branch. The rulesets API returned an empty list; the branch-protection endpoint returned 403 to the integration, so legacy branch protection remains unverified.
- [ ] Confirm tag protection/release permissions restrict who can create version tags. The repository currently has no tags or published releases, and the available integration cannot create or protect a tag.
- [x] Document a vulnerability disclosure process and response targets in `SECURITY.md`.
- [ ] Confirm GitHub private vulnerability reporting is enabled and designate an active response owner.
- [x] Pin CI Python scanner versions in `requirements-security.txt`; weekly Dependabot updates and a scanner-version review procedure are documented.
- [ ] Resolve the 26 OSV advisories currently reported in six scanner-toolchain transitive packages; see [issue #12](https://github.com/ZeroFluxAI/RepoSentinel/issues/12). The findings remain visible in the advisory-only OSV job.
- [ ] Confirm the next scheduled Dependabot cycle and review scanner updates before each release.

## Deferred product boundaries

- [ ] Framework-specific compliance exports require independent validation of mappings to authoritative control requirements; the current evidence bundle is not a compliance report.
- [ ] Additional safe remediation previews require rule-by-rule proof that a patch does not guess application-specific values; current preview remains limited to workflow permission defaults.
- [x] Optional main-branch Slack failure alerts are implemented for Python CI and the security gate; no secret is exposed to pull-request jobs.
- [ ] Configure and test the optional Slack webhook secret if operational alerts are required.
- [ ] Production API deployment is blocked until authentication, repository authorization, isolated workers, storage protection, retention, quotas, and tenant isolation are implemented and reviewed.
- [ ] Multi-tenant RBAC, authenticated dashboard, and persistent scan history remain future work.

## Release decision

**Current status: engineering hardening implemented; release approval still pending.** Owner-controlled governance and validation tasks are tracked in [issue #13](https://github.com/ZeroFluxAI/RepoSentinel/issues/13). Automated checks and workflow definitions provide evidence but do not replace independent review, repository protection configuration, an end-to-end tag-triggered release, confirmation of the vulnerability response owner, or production security controls. Do not describe RepoSentinel as a certified compliance product or expose the service foundation as a production API.

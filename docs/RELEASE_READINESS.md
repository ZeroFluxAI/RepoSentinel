# Release readiness checklist

This checklist records verified engineering evidence and owner-controlled release blockers. It is not an independent security review and does not certify the project as secure or compliant.

## Latest automated verification

Verified on feature branch `feature/web-dashboard`, commit `ede8e5f5fe89146bd09ec6a2516f93850af0fc65`:

- [x] Python CI passed for Python 3.10, 3.11, and 3.12; each matrix job reports 272 tests passed and Ruff clean.
- [x] Windows installation/dashboard smoke test passed, including HTTP endpoint checks.
- [x] Wheel and source distribution build, archive validation, wheel installation, and CLI smoke test passed.
- [x] RepoSentinel Security Gate passed: repository analysis, Semgrep, Gitleaks history scan, SARIF uploads, and the blocking runtime dependency scan completed successfully.
- [x] Full external Onlook repository validation workflow completed successfully.
- [x] CI actions are pinned to full commit SHAs and write-capable permissions are isolated to dedicated jobs.
- [x] Security, evidence, heuristic risk, AI explanation, notifications, and remediation limitations are documented.

Evidence:
- [Python CI](https://github.com/ZeroFluxAI/RepoSentinel/actions/runs/50200808644)
- [Security Gate](https://github.com/ZeroFluxAI/RepoSentinel/actions/runs/50200809062)
- [Onlook validation](https://github.com/ZeroFluxAI/RepoSentinel/actions/runs/50200808537)

These are automated checks on the feature branch. They do not replace owner review, local user acceptance, or independent security assessment.

## Open release blockers

- [ ] **Independent security review:** obtain a review from a qualified person who did not implement the changes. The internal `docs/SECURITY_REVIEW.md` is a self-assessment, not an independent audit.
- [ ] **Scanner-toolchain advisories:** issue [#12](https://github.com/ZeroFluxAI/RepoSentinel/issues/12) remains open. The latest advisory-only OSV job still reports 26 advisories across six packages: `anyio` 4.9.0, `idna` 3.9.0, `mcp` 1.29.0, `pip` 9.0.3, `python-multipart` 0.0.9, and `wcmatch` 8.5.2. Do not suppress these alerts or force incompatible transitive overrides. The pinned Semgrep release currently resolves the affected `mcp` dependency; upgrade only after compatibility and regression testing.
- [ ] **Repository governance:** require Python CI and Security Gate checks before merging to `main`. The integration previously could not verify branch protection (403); repository owner must confirm the settings directly.
- [ ] **Tag/release permissions:** confirm who can create version tags and publish releases. No v1.0 tag or release has been created.
- [ ] **Vulnerability response ownership:** designate an active response owner and verify GitHub private vulnerability reporting is enabled.
- [ ] **Release workflow dry run:** run the documented non-publishing provenance dry run from `main`, inspect the wheel and source archive, and verify signed attestations. Then validate the actual tag-triggered publication path only when release approval is granted.
- [ ] **Local acceptance:** run the dashboard on the user's Windows laptop and manually test local-folder and public-GitHub scans, cancellation/error states, report downloads, and dark/light themes.
- [ ] **PR integration and review:** PR [#15](https://github.com/ZeroFluxAI/RepoSentinel/pull/15) and PR [#16](https://github.com/ZeroFluxAI/RepoSentinel/pull/16) remain draft and unmerged. Review and integrate them in dependency order; do not merge unreviewed code.
- [ ] **Release metadata:** package metadata remains at `0.1.0` and `CHANGELOG.md` still has an Unreleased section. Set the final version and finalize release notes only after the preceding checks and integration are complete.

## Deferred product boundaries

- [ ] Framework-specific compliance exports require independent validation against authoritative control requirements. The current evidence bundle is not a compliance report.
- [ ] Production API deployment remains blocked until authentication, repository authorization, isolated workers, storage protection, retention, quotas, and tenant isolation are implemented and reviewed.
- [ ] Multi-tenant RBAC, authenticated remote dashboard access, and persistent scan history remain future work.
- [ ] Additional remediation previews should be added only when a safe patch can be generated without guessing application-specific values.
- [ ] Optional Slack failure alerts require the owner to configure and test the webhook secret if operational notifications are required.

## Release decision

**Status: automated engineering checks pass on the feature branch; v1.0 release approval is not yet justified.** The latest CI evidence is materially stronger than the earlier checklist, but the toolchain advisories, independent review, owner-controlled repository governance, vulnerability response ownership, end-to-end release validation, local acceptance, and PR integration remain outstanding. Do not describe RepoSentinel as a certified compliance product or expose the service foundation as a production API.

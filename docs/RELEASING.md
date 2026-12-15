# Releasing RepoSentinel

RepoSentinel releases are built by GitHub Actions from version tags. The workflow first runs a blocking OSV scan of the application runtime dependency manifest, then runs the full test suite and lint checks, builds both a wheel and source distribution, verifies their archive structure and exact version match with the requested tag, generates signed SLSA provenance, and only then creates a GitHub release with those artifacts.

## Standard release procedure

1. Confirm the default branch is green in the Python CI and RepoSentinel Security Gate workflows. The tag-triggered release workflow independently runs a blocking OSV scan of `requirements.txt`. Python CI also builds a wheel/source archive and installs the wheel for a CLI smoke test.
2. Update the project version in `pyproject.toml` and relevant release notes.
3. Commit and merge the release preparation.
4. Create and push an annotated semantic-version tag matching the project version, for example:

   ```bash
   git tag -a v0.1.0 -m "RepoSentinel 0.1.0"
   git push origin v0.1.0
   ```

5. Monitor the **Build and publish GitHub release** workflow. A release is created only after tests, lint, distribution builds, and archive checks succeed.
6. Verify the published wheel and source archive on the GitHub Releases page and retain the workflow run as build evidence.

## Security boundaries

- The build job has read-only repository permissions and does not receive a write-capable release token.
- The release job does not check out the repository or execute project build code. It downloads only the artifacts produced by the successful build job.
- The release job receives `contents: write` only to create the GitHub release and `attestations: read` to verify the build provenance.
- The build job uses the pinned `actions/attest` action to create Sigstore-signed SLSA build provenance for the wheel and source distribution. It requires `id-token: write`, `attestations: write`, and `artifact-metadata: write`.
- Before publishing, the isolated release job verifies each downloaded distribution with `gh attestation verify` against this repository. A failed or missing attestation blocks publication.
- The build checks that the wheel and source distribution version exactly matches the version encoded in the release tag.
- The workflow does not publish to PyPI or any other package registry. Trusted publishing must be designed and configured separately.
- Artifact attestations establish build provenance, not that the software is vulnerability-free. Independent security review remains required.

## Manual dispatch

The workflow can also be dispatched with an existing semantic-version tag. The tag must already exist in the repository; the release job validates the tag format and asks GitHub CLI to verify it before creating the release.

## Non-publishing provenance dry run

A maintainer can validate the build and signed provenance without creating a release:

1. Open **Actions → Build and publish GitHub release → Run workflow**.
2. Select the `main` branch.
3. Set `tag` to the exact version tag that would be used for the release (for the current project version, `v0.1.0`).
4. Set `ref` to `main`.
5. Leave `dry_run` enabled.

This runs the blocking runtime OSV scan, tests, lint, wheel/sdist build, package-version check, provenance generation, and in-build attestation verification. The release-publishing job is skipped. It does not create a Git tag or GitHub Release. A real tag-triggered release must still be tested separately.

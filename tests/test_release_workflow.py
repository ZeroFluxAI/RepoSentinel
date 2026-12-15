import re
from pathlib import Path

import yaml


def test_release_workflow_uses_pinned_actions_and_separated_permissions():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert jobs["build"]["permissions"] == {
        "contents": "read", "id-token": "write", "attestations": "write", "artifact-metadata": "write"
    }
    assert jobs["release"]["permissions"] == {"contents": "write", "attestations": "read"}
    assert jobs["release"]["needs"] == "build"
    assert jobs["build"]["needs"] == ["dependency-scan"]
    dependency_scan = jobs["dependency-scan"]
    assert dependency_scan["uses"] == (
        "google/osv-scanner-action/.github/workflows/osv-scanner-reusable.yml@"
        "32d3cd482bdadfb38b186c0ad1b031902d55d932"
    )
    assert dependency_scan["with"]["scan-args"].strip() == "--lockfile=requirements.txt"
    assert dependency_scan["with"]["fail-on-vuln"] is True
    assert dependency_scan["permissions"] == {
        "actions": "read", "contents": "read", "security-events": "write"
    }

    references = []
    for job in jobs.values():
        for step in job.get("steps", []):
            if "uses" in step:
                references.append(step["uses"])
    assert references
    assert all(re.search(r"@[0-9a-fA-F]{40}$", reference) for reference in references)


def test_release_workflow_builds_before_creating_release_without_checkout_in_write_job():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    build_steps = workflow["jobs"]["build"]["steps"]
    release_steps = workflow["jobs"]["release"]["steps"]
    build_names = {step["name"] for step in build_steps}
    assert {"Run test suite", "Run lint", "Build wheel and source distribution"} <= build_names
    assert all("checkout" not in step.get("uses", "") for step in release_steps)
    assert any("gh release create" in step.get("run", "") for step in release_steps)
    metadata_check = next(step for step in build_steps if step.get("name") == "Verify distribution metadata")
    assert metadata_check["env"]["RELEASE_TAG"] == "${{ inputs.tag || github.ref_name }}"
    assert "metadata[\"Version\"]" in metadata_check["run"]
    assert "RELEASE_TAG" in metadata_check["run"]
    release_command = next(step["run"] for step in release_steps if step.get("name") == "Create release with build artifacts")
    assert "v[0-9]+\\.[0-9]+\\.[0-9]+" in release_command


def test_release_workflow_attests_built_artifacts_and_verifies_before_publishing():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    build_steps = workflow["jobs"]["build"]["steps"]
    release_steps = workflow["jobs"]["release"]["steps"]
    attest = next(step for step in build_steps if step.get("name") == "Generate signed SLSA build provenance")
    assert attest["uses"].startswith("actions/attest@")
    assert attest["with"]["subject-path"] == "dist/*"
    verify_index = next(i for i, step in enumerate(release_steps) if step.get("name") == "Verify signed build provenance")
    publish_index = next(i for i, step in enumerate(release_steps) if step.get("name") == "Create release with build artifacts")
    assert verify_index < publish_index
    assert "gh attestation verify" in release_steps[verify_index]["run"]


def test_release_workflow_has_non_publishing_dispatch_dry_run():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert inputs["tag"]["required"] is True
    assert inputs["ref"]["required"] is False
    assert inputs["dry_run"]["default"] is True
    assert inputs["dry_run"]["type"] == "boolean"
    build_steps = workflow["jobs"]["build"]["steps"]
    assert any(step.get("name") == "Verify build provenance before publishing" for step in build_steps)
    release_job = workflow["jobs"]["release"]
    assert "inputs.dry_run != true" in release_job["if"]

import re
from pathlib import Path

import yaml


def test_release_workflow_uses_pinned_actions_and_separated_permissions():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["release"]["permissions"] == {"contents": "write"}
    assert jobs["release"]["needs"] == "build"

    references = []
    for job in jobs.values():
        for step in job["steps"]:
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

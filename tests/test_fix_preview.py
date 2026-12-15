import json

import pytest

from reposentinel.fix_preview import generate_fix_previews, write_fix_previews
from reposentinel.models import Finding, ScanResult


def _result(path):
    return ScanResult(target=".", findings=[
        Finding(
            "workflow-policy",
            "warning",
            "Missing explicit workflow permissions",
            "Declare least-privilege permissions.",
            str(path),
            None,
            "workflow/missing-permissions",
        )
    ])


def test_preview_adds_default_deny_permissions_without_modifying_source(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    original = "name: CI\njobs:\n  test:\n    permissions:\n      contents: read\n"
    workflow.write_text(original, encoding="utf-8")
    previews = generate_fix_previews(tmp_path, _result(workflow))
    assert len(previews) == 1
    assert "+permissions: {}" in previews[0]["diff"]
    assert previews[0]["manual_review_required"] is True
    assert workflow.read_text(encoding="utf-8") == original


def test_preview_skips_workflow_that_already_has_top_level_permissions(tmp_path):
    workflow = tmp_path / "ci.yml"
    workflow.write_text("name: CI\npermissions:\n  contents: read\n", encoding="utf-8")
    assert generate_fix_previews(tmp_path, _result(workflow)) == []


def test_preview_artifact_is_written_separately_and_can_be_refreshed(tmp_path):
    workflow = tmp_path / "ci.yml"
    workflow.write_text("name: CI\n", encoding="utf-8")
    output = tmp_path / "artifacts" / "fix-preview.json"
    count = write_fix_previews(tmp_path, _result(workflow), output)
    refreshed_count = write_fix_previews(tmp_path, _result(workflow), output)
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert count == refreshed_count == 1
    assert payload["preview_only"] is True
    assert payload["previews"][0]["path"] == "ci.yml"
    assert workflow.read_text(encoding="utf-8") == "name: CI\n"


def test_preview_output_cannot_overwrite_source_file(tmp_path):
    workflow = tmp_path / "ci.yml"
    workflow.write_text("name: CI\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must not overwrite"):
        write_fix_previews(tmp_path, _result(workflow), workflow)


def test_preview_output_cannot_overwrite_unrelated_repository_file(tmp_path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("name: CI\n", encoding="utf-8")
    readme = tmp_path / "README.md"
    original = "# Keep this file\n"
    readme.write_text(original, encoding="utf-8")

    with pytest.raises(ValueError, match="must not overwrite"):
        write_fix_previews(tmp_path, _result(workflow), readme)

    assert readme.read_text(encoding="utf-8") == original


def test_preview_deduplicates_multiple_findings_for_same_workflow(tmp_path):
    workflow = tmp_path / "ci.yml"
    workflow.write_text("name: CI\n", encoding="utf-8")
    result = _result(workflow)
    result.findings.append(Finding(
        "workflow-policy",
        "warning",
        "Another missing permissions finding",
        "Declare least-privilege permissions.",
        str(workflow),
        2,
        "workflow/missing-permissions",
    ))

    previews = generate_fix_previews(tmp_path, result)

    assert len(previews) == 1
    assert previews[0]["path"] == "ci.yml"


@pytest.mark.parametrize("document", ["- item\n- another\n", "plain scalar\n", "42\n"])
def test_preview_skips_non_mapping_yaml_documents(tmp_path, document):
    workflow = tmp_path / "ci.yml"
    workflow.write_text(document, encoding="utf-8")

    assert generate_fix_previews(tmp_path, _result(workflow)) == []
    assert workflow.read_text(encoding="utf-8") == document

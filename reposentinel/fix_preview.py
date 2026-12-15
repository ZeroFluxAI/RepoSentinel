"""Preview-only remediation patches for narrowly supported policy findings."""

import difflib
import json
from pathlib import Path

import yaml

from .models import ScanResult


def generate_fix_previews(root: Path, result: ScanResult) -> list[dict]:
    """Generate reviewable patches without modifying any repository source file."""
    root = root.resolve()
    previews = []
    seen_sources = set()
    for finding in result.findings:
        if finding.rule_id != "workflow/missing-permissions" or not finding.path:
            continue
        candidate = Path(finding.path)
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            source_path = candidate.resolve()
            relative_path = source_path.relative_to(root)
        except (OSError, ValueError):
            continue
        if source_path in seen_sources or not source_path.is_file():
            continue
        seen_sources.add(source_path)
        try:
            original = source_path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        try:
            document = yaml.safe_load(original)
        except yaml.YAMLError:
            continue
        # GitHub Actions workflow documents must have a mapping at the root.
        # Inserting a mapping key into a scalar or sequence would create a
        # misleading preview rather than a valid workflow remediation.
        if not isinstance(document, dict) or "permissions" in document:
            continue

        bom = "\ufeff" if original.startswith("\ufeff") else ""
        body = original[len(bom):]
        lines = body.splitlines(keepends=True)
        insertion = 1 if lines and lines[0].strip() == "---" else 0
        if lines and lines[0].lstrip().startswith("%YAML"):
            continue
        updated_lines = lines[:insertion] + ["permissions: {}\n"] + lines[insertion:]
        updated = bom + "".join(updated_lines)
        diff = "".join(difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{relative_path.as_posix()}",
            tofile=f"b/{relative_path.as_posix()}",
            n=0,
        ))
        previews.append({
            "path": relative_path.as_posix(),
            "rule_id": finding.rule_id,
            "title": finding.title,
            "diff": diff,
            "manual_review_required": True,
            "note": (
                "This adds an empty permissions mapping (deny-by-default). "
                "Review the workflow and add only the exact token scopes it needs. "
                "This preview does not modify the source file."
            ),
        })
    return previews


def _is_existing_preview_artifact(path: Path) -> bool:
    """Allow replacement only when an existing in-repository file is our artifact."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    return (
        isinstance(payload, dict)
        and payload.get("schema_version") == 1
        and payload.get("tool") == "RepoSentinel"
        and payload.get("preview_only") is True
        and isinstance(payload.get("previews"), list)
        and payload.get("preview_count") == len(payload["previews"])
    )


def write_fix_previews(root: Path, result: ScanResult, output: Path) -> int:
    """Write preview metadata and diffs to a separate artifact file."""
    root_path = root.resolve()
    previews = generate_fix_previews(root_path, result)
    output_path = output.resolve()
    source_paths = {
        (root_path / item["path"]).resolve()
        for item in previews
    }
    try:
        output_path.relative_to(root_path)
        output_is_inside_repository = True
    except ValueError:
        output_is_inside_repository = False

    if output_path in source_paths or (
        output_is_inside_repository
        and output_path.exists()
        and not _is_existing_preview_artifact(output_path)
    ):
        raise ValueError("Fix-preview output must not overwrite a repository source file or unrelated file.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        "schema_version": 1,
        "tool": "RepoSentinel",
        "preview_only": True,
        "preview_count": len(previews),
        "previews": previews,
    }, indent=2) + "\n", encoding="utf-8")
    return len(previews)

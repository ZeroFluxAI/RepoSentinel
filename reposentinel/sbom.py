"""Generate a CycloneDX SBOM from supported dependency manifests."""

import json
import re
import uuid
from pathlib import Path
from urllib.parse import quote

from cyclonedx.exception import MissingOptionalDependencyException
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packaging.requirements import InvalidRequirement, Requirement


def _component(name: str, version: str | None, ecosystem: str) -> dict:
    normalized = re.sub(r"[-_.]+", "-", name).lower()
    encoded_name = quote(normalized, safe="/")
    purl = f"pkg:{ecosystem}/{encoded_name}"
    if version:
        purl += f"@{quote(version, safe='')}"
    component = {"type": "library", "name": name, "purl": purl}
    if version:
        component["version"] = version
    return component


def _python_components(root: Path) -> list[dict]:
    manifest = root / "requirements.txt"
    if not manifest.is_file():
        return []
    components = []
    for raw_line in manifest.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "-", "--")):
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            continue
        exact_versions = [
            spec.version for spec in requirement.specifier
            if spec.operator == "==" and "*" not in spec.version
        ]
        version = exact_versions[0] if len(exact_versions) == 1 else None
        components.append(_component(requirement.name, version, "pypi"))
    return components


def _npm_components(root: Path) -> list[dict]:
    lockfile = root / "package-lock.json"
    if not lockfile.is_file():
        return []
    data = json.loads(lockfile.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise TypeError("package-lock.json must contain a packages object (lockfileVersion 2 or 3)")
    components = []
    for path, package in data["packages"].items():
        if not path or not isinstance(package, dict) or not package.get("version"):
            continue
        name = package.get("name") or path.rsplit("node_modules/", 1)[-1]
        if name:
            components.append(_component(str(name), str(package["version"]), "npm"))
    return components


def generate_sbom(root: Path) -> dict:
    """Create a CycloneDX 1.5 inventory from requirements.txt and package-lock.json."""
    root = root.resolve()
    components = _python_components(root) + _npm_components(root)
    unique = {(item["purl"], item["name"]): item for item in components}
    ordered = sorted(unique.values(), key=lambda item: (item["purl"], item["name"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": root.name or "repository",
                "version": "unknown",
            }
        },
        "components": ordered,
    }


def validate_sbom(bom: dict) -> None:
    """Validate a generated CycloneDX 1.5 document against the official strict schema."""
    serialized = json.dumps(bom)
    try:
        validation_error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(serialized)
    except MissingOptionalDependencyException as exc:
        raise RuntimeError(
            "CycloneDX JSON validation dependencies are unavailable; reinstall RepoSentinel."
        ) from exc
    if validation_error:
        raise ValueError(
            "Generated CycloneDX 1.5 SBOM failed schema validation: "
            f"{validation_error.data.message}"
        )


def write_sbom(root: Path, output: Path) -> int:
    """Validate and write a CycloneDX JSON file; return its component count."""
    bom = generate_sbom(root)
    validate_sbom(bom)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    return len(bom["components"])

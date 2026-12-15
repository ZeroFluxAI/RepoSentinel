"""Generate a CycloneDX SBOM from supported dependency manifests and lockfiles."""

import json
import re
import tomllib
import uuid
from pathlib import Path
from urllib.parse import quote

from cyclonedx.exception import MissingOptionalDependencyException
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packaging.requirements import InvalidRequirement, Requirement

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 compatibility
    import tomli as tomllib


_EXCLUDED_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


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


def _exact_version(requirement: Requirement) -> str | None:
    exact_versions = [
        spec.version for spec in requirement.specifier
        if spec.operator == "==" and "*" not in spec.version
    ]
    return exact_versions[0] if len(exact_versions) == 1 else None


def _add_requirement(components: list[dict], raw: str) -> None:
    try:
        requirement = Requirement(raw)
    except InvalidRequirement:
        return
    components.append(_component(requirement.name, _exact_version(requirement), "pypi"))


def _python_components(root: Path) -> list[dict]:
    components = []
    requirement_files = sorted(
        path for path in root.rglob("requirements*.txt")
        if not any(part in _EXCLUDED_PARTS for part in path.relative_to(root).parts)
    )
    for manifest in requirement_files:
        for raw_line in manifest.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("#", "-", "--")):
                continue
            _add_requirement(components, line)

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        project = data.get("project", {})
        if isinstance(project, dict):
            for raw in project.get("dependencies", []) or []:
                if isinstance(raw, str):
                    _add_requirement(components, raw)
            optional = project.get("optional-dependencies", {})
            if isinstance(optional, dict):
                for group in optional.values():
                    if isinstance(group, list):
                        for raw in group:
                            if isinstance(raw, str):
                                _add_requirement(components, raw)

    for lock_name in ("poetry.lock", "uv.lock", "pdm.lock"):
        lockfile = root / lock_name
        if not lockfile.is_file():
            continue
        data = tomllib.loads(lockfile.read_text(encoding="utf-8"))
        packages = data.get("package", data.get("packages", [])) or []
        if not isinstance(packages, list):
            raise TypeError(f"{lock_name} must contain a package array.")
        for package in packages:
            if not isinstance(package, dict):
                continue
            name = package.get("name")
            version = package.get("version")
            if isinstance(name, str) and isinstance(version, str):
                components.append(_component(name, version, "pypi"))

    pipfile_lock = root / "Pipfile.lock"
    if pipfile_lock.is_file():
        data = json.loads(pipfile_lock.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("Pipfile.lock must contain a JSON object.")
        for section in ("default", "develop"):
            packages = data.get(section, {}) or {}
            if not isinstance(packages, dict):
                raise TypeError(f"Pipfile.lock {section} section must be an object.")
            for name, package in packages.items():
                if not isinstance(package, dict):
                    continue
                raw_version = package.get("version")
                version = None
                if isinstance(raw_version, str):
                    candidate = raw_version[2:] if raw_version.startswith("==") else raw_version
                    if candidate and not any(symbol in candidate for symbol in "<>!=*"):
                        version = candidate
                components.append(_component(str(name), version, "pypi"))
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
    """Create a CycloneDX 1.5 inventory from supported Python and npm manifests/lockfiles."""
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

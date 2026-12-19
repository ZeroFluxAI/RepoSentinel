"""Generate a CycloneDX SBOM from supported dependency manifests and lockfiles."""

import json
import re
import uuid
from pathlib import Path
from urllib.parse import quote

import yaml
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
    normalized = re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name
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
                    candidate = raw_version.removeprefix("==")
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



def _javascript_components(root: Path) -> list[dict]:
    components = []
    pnpm = root / "pnpm-lock.yaml"
    if pnpm.is_file():
        data = yaml.safe_load(pnpm.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("pnpm-lock.yaml must contain a YAML object.")
        packages = data.get("packages", {})
        if not isinstance(packages, dict):
            raise TypeError("pnpm-lock.yaml packages section must be an object.")
        for key, package in packages.items():
            if not isinstance(key, str) or not isinstance(package, dict):
                continue
            name = package.get("name")
            version = package.get("version")
            clean_key = key.lstrip("/")
            inferred_name = None
            inferred_version = None
            if clean_key.startswith("@"):
                scope_end = clean_key.find("/")
                version_separator = clean_key.find("@", scope_end + 1) if scope_end >= 0 else -1
                if version_separator > 0:
                    inferred_name = clean_key[:version_separator]
                    inferred_version = clean_key[version_separator + 1:]
                else:
                    parts = clean_key.split("/")
                    if len(parts) >= 3:
                        inferred_name = "/".join(parts[:2])
                        inferred_version = parts[2]
            elif "@" in clean_key:
                inferred_name, _, inferred_version = clean_key.partition("@")
            else:
                parts = clean_key.split("/")
                if len(parts) >= 2:
                    inferred_name, inferred_version = parts[0], parts[1]
            if not isinstance(name, str):
                name = inferred_name
            if not isinstance(version, str):
                version = inferred_version
            if isinstance(name, str) and isinstance(version, str):
                version = version.split("(", 1)[0].split("_", 1)[0]
                if version:
                    components.append(_component(name, version, "npm"))

    yarn = root / "yarn.lock"
    if yarn.is_file():
        data = yaml.safe_load(yarn.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise TypeError("yarn.lock must contain a YAML-compatible mapping.")
        for selector, package in data.items():
            if selector == "__metadata" or not isinstance(selector, str) or not isinstance(package, dict):
                continue
            resolution = package.get("resolution")
            name = None
            if isinstance(resolution, str) and "@npm:" in resolution:
                name = resolution.split("@npm:", 1)[0]
            if not name:
                first_selector = selector.split(",", 1)[0].strip().strip('"').strip("'")
                if "@" in first_selector:
                    name = first_selector.rsplit("@", 1)[0]
            version = package.get("version")
            if isinstance(name, str) and name and isinstance(version, str):
                components.append(_component(name, version, "npm"))
    return components



def _parse_jsonc(text: str) -> object:
    """Parse Bun's JSONC lockfile syntax without altering quoted string contents."""
    without_comments = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            without_comments.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            without_comments.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < len(text):
            if text[index + 1] == "/":
                index += 2
                while index < len(text) and text[index] not in "\r\n":
                    index += 1
                continue
            if text[index + 1] == "*":
                index += 2
                while index + 1 < len(text) and text[index:index + 2] != "*/":
                    if text[index] in "\r\n":
                        without_comments.append(text[index])
                    index += 1
                if index + 1 >= len(text):
                    raise ValueError("bun.lock contains an unterminated block comment.")
                index += 2
                continue
        without_comments.append(char)
        index += 1

    source = "".join(without_comments)
    normalized = []
    index = 0
    in_string = False
    escaped = False
    while index < len(source):
        char = source[index]
        if in_string:
            normalized.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            normalized.append(char)
            index += 1
            continue
        if char == ",":
            lookahead = index + 1
            while lookahead < len(source) and source[lookahead].isspace():
                lookahead += 1
            if lookahead < len(source) and source[lookahead] in "}]":
                index += 1
                continue
        normalized.append(char)
        index += 1
    try:
        return json.loads("".join(normalized))
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"bun.lock contains invalid JSONC at line {exc.lineno}, column {exc.colno}."
        ) from exc


def _bun_components(root: Path) -> list[dict]:
    """Read exact npm package versions from Bun's JSONC bun.lock format."""
    lockfile = root / "bun.lock"
    if not lockfile.is_file():
        return []
    data = _parse_jsonc(lockfile.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError("bun.lock must contain a JSON object.")
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        raise TypeError("bun.lock packages section must be an object.")
    components = []
    for package_name, entry in packages.items():
        if not isinstance(package_name, str) or not isinstance(entry, list) or not entry:
            continue
        identifier = entry[0]
        if not isinstance(identifier, str):
            continue
        name, separator, version = identifier.rpartition("@")
        if not separator or not name or not version:
            continue
        # Bun package identifiers use name@version, including scoped names.
        # Do not turn aliases or non-registry references into misleading npm PURLs.
        if (
            version.startswith(("npm:", "file:", "workspace:"))
            or "npm:" in name
            or "file:" in name
            or "workspace:" in name
            or (not name.startswith("@") and "@" in name)
        ):
            continue
        if any(char.isspace() for char in version):
            continue
        components.append(_component(name, version, "npm"))
    return components

def _native_ecosystem_components(root: Path) -> list[dict]:
    components = []
    cargo = root / "Cargo.lock"
    if cargo.is_file():
        data = tomllib.loads(cargo.read_text(encoding="utf-8"))
        packages = data.get("package", [])
        if not isinstance(packages, list):
            raise TypeError("Cargo.lock must contain a package array.")
        for package in packages:
            if isinstance(package, dict):
                name, version = package.get("name"), package.get("version")
                if isinstance(name, str) and isinstance(version, str):
                    components.append(_component(name, version, "cargo"))

    go_sum = root / "go.sum"
    if go_sum.is_file():
        seen = set()
        for raw_line in go_sum.read_text(encoding="utf-8").splitlines():
            fields = raw_line.split()
            if len(fields) < 2:
                continue
            name, raw_version = fields[0], fields[1]
            version = raw_version.removesuffix("/go.mod")
            if not name or not version or any(char.isspace() for char in name):
                continue
            identity = (name, version)
            if identity not in seen:
                seen.add(identity)
                components.append(_component(name, version, "golang"))
    return components


def generate_sbom(root: Path) -> dict:
    """Create a CycloneDX 1.5 inventory from supported Python and npm manifests/lockfiles."""
    root = root.resolve()
    components = (
        _python_components(root)
        + _npm_components(root)
        + _javascript_components(root)
        + _bun_components(root)
        + _native_ecosystem_components(root)
    )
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

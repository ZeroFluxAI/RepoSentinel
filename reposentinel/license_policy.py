"""Repository license declaration and deny-list policy checks."""

import json
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 compatibility
    import tomli as tomllib
from pathlib import Path

from .models import Finding

_MANIFESTS = ("pyproject.toml", "package.json")
_LICENSE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*")


def _read_declared_license(path: Path) -> str | None:
    """Read a project's own declared license; never infer it from a LICENSE file."""
    try:
        if path.name == "pyproject.toml":
            with path.open("rb") as handle:
                document = tomllib.load(handle)
            project = document.get("project", {})
            value = project.get("license") if isinstance(project, dict) else None
            if isinstance(value, str):
                return value.strip() or None
            if isinstance(value, dict):
                expression = value.get("text") or value.get("file")
                return expression.strip() if isinstance(expression, str) and expression.strip() else None
            return None

        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            return None
        value = document.get("license")
        return value.strip() if isinstance(value, str) and value.strip() else None
    except (OSError, UnicodeError, json.JSONDecodeError, tomllib.TOMLDecodeError):
        return None


def _matches_denied_expression(expression: str, denied: set[str]) -> list[str]:
    """Match denied SPDX identifiers as complete tokens in compound expressions."""
    tokens = set(_LICENSE_TOKEN.findall(expression))
    return sorted(tokens & denied)


def license_policy(root: Path, policy: dict) -> list[Finding]:
    """Check first-party project manifests against explicit license policy."""
    manifests = [root / name for name in _MANIFESTS if (root / name).is_file()]
    if not manifests:
        return []

    denied_values = policy.get("denied_licenses", [])
    if not isinstance(denied_values, list) or any(not isinstance(item, str) for item in denied_values):
        return [Finding(
            "license-policy", "warning", "Invalid denied license configuration",
            "policy.denied_licenses must be an array of SPDX license identifiers.",
            ".reposentinel.toml", rule_id="license/invalid-deny-list",
        )]
    denied = {item.strip() for item in denied_values if item.strip()}
    require_declared = policy.get("require_declared_license", False)
    findings: list[Finding] = []

    for manifest in manifests:
        declared = _read_declared_license(manifest)
        if declared is None:
            if require_declared:
                findings.append(Finding(
                    "license-policy", "warning", "Project license is not declared",
                    "Declare the project's license in its package manifest so downstream users can assess reuse terms.",
                    str(manifest), rule_id=f"license/undeclared/{manifest.name}",
                ))
            continue
        matches = _matches_denied_expression(declared, denied)
        if matches:
            findings.append(Finding(
                "license-policy", "warning", "Project declares a denied license",
                "The declared license expression contains a license identifier blocked by repository policy: "
                + ", ".join(matches) + ". Review the project's distribution and reuse requirements.",
                str(manifest), rule_id=f"license/denied/{manifest.name}/" + "-".join(matches),
            ))
    return findings

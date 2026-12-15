"""Generate SPDX 2.3 JSON inventories from supported dependency manifests."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .sbom import (
    _javascript_components,
    _native_ecosystem_components,
    _npm_components,
    _python_components,
)


def generate_spdx(root: Path) -> dict:
    """Create an SPDX 2.3 document from the same supported inventory as CycloneDX."""
    root = root.resolve()
    components = (
        _python_components(root) + _npm_components(root)
        + _javascript_components(root) + _native_ecosystem_components(root)
    )
    unique = {(item["purl"], item["name"]): item for item in components}
    packages = []
    described = []
    for component in sorted(unique.values(), key=lambda item: (item["purl"], item["name"])):
        package_id = "SPDXRef-Package-" + hashlib.sha256(
            component["purl"].encode("utf-8")
        ).hexdigest()[:20]
        package = {
            "name": component["name"],
            "SPDXID": package_id,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "LIBRARY",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component["purl"],
            }],
        }
        if component.get("version"):
            package["versionInfo"] = component["version"]
        packages.append(package)
        described.append(package_id)

    created = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": root.name or "repository",
        "documentNamespace": f"https://spdx.org/spdxdocs/reposentinel-{uuid.uuid4()}",
        "creationInfo": {
            "creators": ["Tool: RepoSentinel"],
            "created": created,
        },
        "packages": packages,
        "documentDescribes": described,
    }


def write_spdx(root: Path, output: Path) -> int:
    """Write an SPDX 2.3 JSON inventory and return its package count."""
    document = generate_spdx(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return len(document["packages"])

"""Generate machine-readable scan evidence bundles with explicit scope limitations."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__


def generate_evidence(result) -> dict:
    """Build a portable evidence bundle; it does not assert regulatory compliance."""
    report = result.to_dict()
    payload = {
        "schema": "urn:reposentinel:evidence:v1",
        "schema_version": 1,
        "tool": {"name": "RepoSentinel", "version": __version__},
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "scope": {
            "target": result.target,
            "scanned_at": report["scanned_at"],
            "checks": report["checks"],
            "limitations": [
                "Evidence covers only checks that ran and findings they reported.",
                "A check with no findings is not proof that its control is fully effective.",
                "This bundle is not a compliance certification or independent audit.",
                "Framework control mappings are intentionally omitted until validated against authoritative control requirements.",
            ],
        },
        "summary": {
            "finding_count": report["finding_count"],
            "actionable_count": report["actionable_count"],
            "suppressed_count": report["suppressed_count"],
            "baselined_count": report["baselined_count"],
            "observed_risk_index": report["observed_risk_index"],
            "observed_risk_rating": report["observed_risk_rating"],
            "risk_index_method": report["risk_index_method"],
        },
        "findings": report["findings"],
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["integrity"] = {
        "algorithm": "sha256",
        "digest": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "signed": False,
        "note": "Digest detects accidental changes only when compared with a separately trusted copy; it is not a digital signature.",
    }
    return payload


def write_evidence(result, output: Path) -> int:
    """Write the evidence bundle and return its finding count."""
    bundle = generate_evidence(result)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bundle["summary"]["finding_count"]

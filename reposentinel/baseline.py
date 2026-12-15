"""Versioned finding baseline management."""

import json
import re
from pathlib import Path

from .models import Finding, ScanResult

_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_BASELINE_VERSION = 1


def _actionable_fingerprints(result: ScanResult) -> list[str]:
    return sorted({
        finding.fingerprint
        for finding in result.findings
        if finding.severity.lower() != "info" and not finding.suppressed
    })


def write_baseline(result: ScanResult, path: Path) -> int:
    """Write a deterministic baseline of current actionable, unsuppressed findings."""
    fingerprints = _actionable_fingerprints(result)
    payload = {
        "schema_version": _BASELINE_VERSION,
        "tool": "RepoSentinel",
        "fingerprints": fingerprints,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(fingerprints)


def apply_baseline(result: ScanResult, path: Path) -> int:
    """Mark findings present in a validated baseline; return the number of matches."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read RepoSentinel baseline: {exc}") from exc
    if not isinstance(payload, dict):
        raise TypeError("RepoSentinel baseline must be a JSON object.")
    if payload.get("schema_version") != _BASELINE_VERSION or payload.get("tool") != "RepoSentinel":
        raise ValueError("Unsupported RepoSentinel baseline format or version.")
    fingerprints = payload.get("fingerprints")
    if not isinstance(fingerprints, list):
        raise TypeError("RepoSentinel baseline fingerprints must be a JSON array.")
    if len(fingerprints) > 1_000_000:
        raise ValueError("RepoSentinel baseline contains too many fingerprints.")
    if any(not isinstance(item, str) or not _FINGERPRINT_RE.fullmatch(item) for item in fingerprints):
        raise TypeError("RepoSentinel baseline contains an invalid SHA-256 fingerprint.")
    if len(set(fingerprints)) != len(fingerprints):
        raise ValueError("RepoSentinel baseline contains duplicate fingerprints.")

    known = set(fingerprints)
    matched_fingerprints = set()
    for finding in result.findings:
        finding.baseline_checked = True
        finding.baselined = not finding.suppressed and finding.fingerprint in known
        if finding.baselined:
            matched_fingerprints.add(finding.fingerprint)

    stale = known - matched_fingerprints
    for fingerprint in sorted(stale):
        result.findings.append(Finding(
            "baseline", "info", "Baseline entry is no longer present",
            f"Fingerprint {fingerprint[:12]} was not found in the current scan; review and refresh the baseline.",
            rule_id=f"baseline/stale/{fingerprint[:12]}",
        ))
    return len(matched_fingerprints)

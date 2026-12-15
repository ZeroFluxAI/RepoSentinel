"""Reasoned, expiring finding suppressions."""

import re
from datetime import date

from .models import Finding, ScanResult

_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


def apply_suppressions(
    result: ScanResult,
    entries: list,
    today: date | None = None,
) -> None:
    """Apply exact-fingerprint suppressions with mandatory reasons and expiry dates."""
    if not isinstance(entries, list):
        raise ValueError("The suppressions setting must be an array of tables.")
    current_date = today or date.today()
    findings_by_fingerprint = {item.fingerprint: item for item in result.findings}

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Suppression entry {index + 1} must be a table.")
        fingerprint = entry.get("fingerprint")
        reason = entry.get("reason")
        expires = entry.get("expires")
        if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.fullmatch(fingerprint):
            raise ValueError(
                f"Suppression entry {index + 1} needs a 64-character lowercase SHA-256 fingerprint."
            )
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"Suppression entry {index + 1} needs a non-empty reason.")
        if not isinstance(expires, str):
            raise ValueError(
                f"Suppression entry {index + 1} needs an ISO date expiry, for example 2027-01-31."
            )
        try:
            expiry_date = date.fromisoformat(expires)
        except ValueError as exc:
            raise ValueError(
                f"Suppression entry {index + 1} has an invalid expiry date."
            ) from exc

        finding = findings_by_fingerprint.get(fingerprint)
        if expiry_date < current_date:
            result.findings.append(Finding(
                "suppressions", "warning", "Finding suppression has expired",
                f"Suppression {fingerprint[:12]} expired on {expiry_date.isoformat()}; review the finding and renew or remove the entry.",
                rule_id=f"suppression/expired/{fingerprint[:12]}",
            ))
            continue
        if finding is None:
            result.findings.append(Finding(
                "suppressions", "info", "Suppression does not match a current finding",
                f"No current finding matches fingerprint {fingerprint[:12]}; remove the stale entry after review.",
                rule_id=f"suppression/stale/{fingerprint[:12]}",
            ))
            continue

        finding.suppressed = True
        finding.suppression_reason = reason.strip()
        finding.suppression_expires = expiry_date.isoformat()

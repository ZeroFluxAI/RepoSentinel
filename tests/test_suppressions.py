from datetime import date

import pytest

from reposentinel.models import Finding, ScanResult
from reposentinel.suppressions import apply_suppressions


def _result():
    finding = Finding(
        "terraform-policy", "high", "Public ingress", "Restrict the ingress.",
        "main.tf", 12, "terraform/public-ingress",
    )
    return ScanResult(target=".", findings=[finding]), finding


def test_exact_fingerprint_suppression_requires_reason_and_expiry():
    result, finding = _result()
    apply_suppressions(result, [{
        "fingerprint": finding.fingerprint,
        "reason": "Temporary exception approved in change review.",
        "expires": "2027-01-31",
    }], today=date(2026, 12, 15))
    assert finding.suppressed is True
    assert finding.suppression_expires == "2027-01-31"
    assert result.has_findings is False
    assert result.to_dict()["findings"][0]["suppression_reason"].startswith("Temporary")


def test_expired_suppression_does_not_hide_finding():
    result, finding = _result()
    apply_suppressions(result, [{
        "fingerprint": finding.fingerprint,
        "reason": "Old exception.",
        "expires": "2026-12-14",
    }], today=date(2026, 12, 15))
    assert finding.suppressed is False
    assert result.has_findings is True
    assert any(item.rule_id == "suppression/expired/" + finding.fingerprint[:12] for item in result.findings)


@pytest.mark.parametrize("entry", [
    {"fingerprint": "bad", "reason": "reason", "expires": "2027-01-01"},
    {"fingerprint": "a" * 64, "reason": "", "expires": "2027-01-01"},
    {"fingerprint": "a" * 64, "reason": "reason", "expires": "not-a-date"},
])
def test_invalid_suppression_fails_closed(entry):
    result, _ = _result()
    with pytest.raises(ValueError):
        apply_suppressions(result, [entry], today=date(2026, 12, 15))


def test_stale_suppression_is_reported_without_hiding_findings():
    result, finding = _result()
    apply_suppressions(result, [{
        "fingerprint": "a" * 64,
        "reason": "Old exception.",
        "expires": "2027-01-01",
    }], today=date(2026, 12, 15))
    assert finding.suppressed is False
    assert result.has_findings is True
    assert any(item.rule_id == "suppression/stale/" + "a" * 12 for item in result.findings)


def test_sarif_preserves_suppression_reason_and_expiry():
    from reposentinel.cli import _sarif_report

    result, finding = _result()
    apply_suppressions(result, [{
        "fingerprint": finding.fingerprint,
        "reason": "Accepted risk under tracked exception.",
        "expires": "2027-01-31",
    }], today=date(2026, 12, 15))
    sarif = _sarif_report(result)
    suppression = sarif["runs"][0]["results"][0]["suppressions"][0]
    assert suppression["kind"] == "external"
    assert suppression["justification"] == "Accepted risk under tracked exception."
    assert suppression["properties"]["expires"] == "2027-01-31"

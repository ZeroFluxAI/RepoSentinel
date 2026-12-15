import json

import pytest

from reposentinel.models import Finding, ScanResult
from reposentinel.notifications import _validate_slack_webhook, send_slack_summary


class _Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        data = b"ok"
        return data if size < 0 else data[:size]


def test_slack_webhook_url_is_strictly_validated():
    _validate_slack_webhook("https://hooks.slack.com/services/T123/B123/secret")
    with pytest.raises(ValueError):
        _validate_slack_webhook("http://hooks.slack.com/services/T123/B123/secret")
    with pytest.raises(ValueError):
        _validate_slack_webhook("https://example.com/services/T123/B123/secret")
    with pytest.raises(ValueError):
        _validate_slack_webhook("https://hooks.slack.com/services/T123/B123/secret?token=leak")
    with pytest.raises(ValueError, match="standard HTTPS port"):
        _validate_slack_webhook("https://hooks.slack.com:444/services/T123/B123/secret")


def test_slack_notification_sends_aggregate_metrics_only(monkeypatch):
    result = ScanResult(
        "private/repository/path",
        findings=[Finding("gitleaks", "high", "Secret title", "Sensitive finding text.", "/private/file.py")],
    )
    captured = {}

    class _Opener:
        def open(self, request, timeout):
            captured["url"] = request.full_url
            captured["timeout"] = timeout
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _Response()

    def fake_build_opener(handler):
        captured["redirect_handler"] = handler.__class__.__name__
        return _Opener()

    monkeypatch.setattr("reposentinel.notifications.build_opener", fake_build_opener)
    monkeypatch.setenv("REPOSENTINEL_SLACK_WEBHOOK", "https://hooks.slack.com/services/T123/B123/secret")
    send_slack_summary(result)
    message = captured["body"]["text"]
    assert captured["timeout"] == 15
    assert captured["redirect_handler"] == "_RejectRedirects"
    assert "risk 25/100" in message
    assert "1 actionable" in message
    assert "Sensitive finding text" not in message
    assert "Secret title" not in message
    assert "/private/file.py" not in message
    assert "private/repository/path" not in message


def test_slack_notification_requires_opt_in_secret_and_rejects_redirect(monkeypatch):
    result = ScanResult("repo")
    monkeypatch.delenv("REPOSENTINEL_SLACK_WEBHOOK", raising=False)
    with pytest.raises(ValueError, match="Set REPOSENTINEL_SLACK_WEBHOOK"):
        send_slack_summary(result)
    monkeypatch.setattr(
        "reposentinel.notifications.build_opener",
        lambda *args, **kwargs: pytest.fail("Invalid host must be rejected before network"),
    )
    with pytest.raises(ValueError, match="HTTPS Slack incoming-webhook"):
        send_slack_summary(result, "https://evil.example/services/T123/B123/secret")


def test_cli_slack_notification_is_explicitly_opt_in(monkeypatch, tmp_path, capsys):
    import sys

    from reposentinel import cli

    called = []
    output = tmp_path / "scan.txt"
    scan_result = ScanResult("repo", findings=[
        Finding(
            "terraform-policy", "high", "Public ingress", "Restrict ingress.",
            "infra/main.tf", 4, "terraform/aws-public-ingress/web/0",
        ),
        Finding(
            "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
            "infra/main.tf", 8, "terraform/aws-iam-wildcard/admin/0",
        ),
    ])
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: scan_result)

    def notify(result, attack_paths=None):
        assert output.exists()
        assert attack_paths["candidate_count"] == 1
        assert attack_paths["candidates"][0]["triage"]["score"] == 88
        called.append(result)

    monkeypatch.setattr(cli, "send_slack_summary", notify)
    monkeypatch.setattr(sys, "argv", [
        "reposentinel", "scan", str(tmp_path), "--local-only", "--notify-slack", "--output", str(output)
    ])
    assert cli.main() == 1
    assert len(called) == 1
    assert "Slack summary notification sent" in capsys.readouterr().err



def test_slack_summary_includes_candidate_counts_without_sensitive_details(monkeypatch):
    result = ScanResult(
        "private/repository/path",
        findings=[
            Finding(
                "terraform-policy", "high", "Public ingress", "Restrict ingress.",
                "infra/main.tf", 4, "terraform/aws-public-ingress/web/0",
            ),
            Finding(
                "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
                "infra/main.tf", 8, "terraform/aws-iam-wildcard/admin/0",
            ),
        ],
    )
    captured = {}

    class _Opener:
        def open(self, request, timeout):
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _Response()

    monkeypatch.setattr("reposentinel.notifications.build_opener", lambda handler: _Opener())
    monkeypatch.setenv(
        "REPOSENTINEL_SLACK_WEBHOOK",
        "https://hooks.slack.com/services/T123/B123/secret",
    )
    send_slack_summary(result)
    message = captured["body"]["text"]
    assert "1 risk candidate" in message
    assert "highest candidate high (88/100)" in message
    assert "infra/main.tf" not in message
    assert "Public ingress" not in message
    assert "Wildcard IAM" not in message


def test_slack_summary_reports_zero_candidates(monkeypatch):
    result = ScanResult("repo")
    captured = {}

    class _Opener:
        def open(self, request, timeout):
            captured["message"] = json.loads(request.data.decode("utf-8"))["text"]
            return _Response()

    monkeypatch.setattr("reposentinel.notifications.build_opener", lambda handler: _Opener())
    monkeypatch.setenv(
        "REPOSENTINEL_SLACK_WEBHOOK",
        "https://hooks.slack.com/services/T123/B123/secret",
    )
    send_slack_summary(result)
    assert "0 risk candidates" in captured["message"]

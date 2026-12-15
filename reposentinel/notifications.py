"""Opt-in, summary-only Slack notifications using an incoming webhook."""

import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .attack_paths import build_attack_paths


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def _validate_slack_webhook(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "hooks.slack.com"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r"/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", parsed.path)
    ):
        raise ValueError("Slack notification requires an HTTPS Slack incoming-webhook URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Slack webhook URL has an invalid port.") from exc
    if port not in {None, 443}:
        raise ValueError("Slack webhook URL must use the standard HTTPS port.")
    if len(url) > 2048:
        raise ValueError("Slack webhook URL exceeds the allowed length.")


def send_slack_summary(
    result,
    webhook_url: str | None = None,
    attack_paths: dict | None = None,
) -> None:
    """Send aggregate scan metrics only; never send finding text, paths, or repository target."""
    url = webhook_url or os.environ.get("REPOSENTINEL_SLACK_WEBHOOK")
    if not url:
        raise ValueError("Set REPOSENTINEL_SLACK_WEBHOOK to opt in to Slack notifications.")
    _validate_slack_webhook(url)

    if attack_paths is None:
        attack_paths = build_attack_paths(result.findings)
    candidates = attack_paths["candidates"]
    candidate_count = len(candidates)
    candidate_label = "risk candidate" if candidate_count == 1 else "risk candidates"
    candidate_summary = f"{candidate_count} {candidate_label}"
    if candidates:
        highest = max(
            candidates,
            key=lambda item: (
                item["triage"]["score"],
                item["triage"]["priority"],
            ),
        )
        candidate_summary += (
            f" | highest candidate {highest['triage']['priority']} "
            f"({highest['triage']['score']}/100)"
        )

    summary = result.to_dict()
    message = (
        "RepoSentinel scan completed | "
        f"risk {summary['observed_risk_index']}/100 ({summary['observed_risk_rating']}) | "
        f"{candidate_summary} | "
        f"{summary['actionable_count']} actionable | "
        f"{summary['suppressed_count']} suppressed | "
        f"{summary['finding_count']} total | "
        f"{summary['scanned_at']}"
    )
    request = Request(
        url,
        data=json.dumps({"text": message}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = build_opener(_RejectRedirects())
    try:
        with opener.open(request, timeout=15) as response:
            body = response.read(4096).decode("utf-8", errors="replace")
            if response.status != 200 or body.strip() != "ok":
                raise RuntimeError("Slack did not confirm the notification.")
    except (OSError, UnicodeError, TimeoutError) as exc:
        raise RuntimeError("Slack notification failed; the webhook URL was not logged.") from exc

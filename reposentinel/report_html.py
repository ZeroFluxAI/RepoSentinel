"""Self-contained, escaped HTML report rendering."""

from html import escape  # noqa: I001


_STYLES = """
:root { color-scheme: light dark; font-family: system-ui, sans-serif; }
body { margin: 0; padding: 2rem; background: #101820; color: #e8eef2; }
main { max-width: 1100px; margin: auto; }
h1, h2 { line-height: 1.2; }
.muted { color: #a8bac6; overflow-wrap: anywhere; }
.summary { display: flex; flex-wrap: wrap; gap: .8rem; margin: 1.5rem 0; }
.metric, .finding, .checks { border: 1px solid #344955; border-radius: .7rem; padding: 1rem; background: #182630; }
.metric { min-width: 130px; }
.metric strong { display: block; font-size: 1.5rem; }
.finding { margin: .8rem 0; }
.finding h3 { margin: .3rem 0 .6rem; }
.severity { font-weight: 700; text-transform: uppercase; letter-spacing: .04em; }
.critical, .high { color: #ff8e8e; }
.warning { color: #ffd37b; }
.info { color: #9dd8ff; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; }
code { overflow-wrap: anywhere; }
footer { margin-top: 2rem; color: #a8bac6; font-size: .9rem; }
"""


def render_html(result) -> str:
    """Render a static HTML report; all finding-controlled text is HTML-escaped."""
    summary = result.to_dict()
    metric_cards = [
        ("Observed risk index", f"{summary['observed_risk_index']}/100 · {summary['observed_risk_rating']}"),
        ("Total findings", summary["finding_count"]),
        ("Actionable", summary["actionable_count"]),
        ("Suppressed", summary["suppressed_count"]),
        ("Baseline matches", summary["baselined_count"]),
    ]
    metrics = "".join(
        f'<div class="metric"><strong>{escape(str(value))}</strong>{escape(label)}</div>'
        for label, value in metric_cards
    )

    checks = "".join(
        f"<li><code>{escape(str(name))}</code>: {escape(str(status))}</li>"
        for name, status in sorted(result.checks.items())
    )
    finding_cards = []
    for finding in result.findings:
        severity = finding.severity.lower()
        severity_class = severity if severity in {"critical", "high", "warning", "info"} else "info"
        state = (
            "Suppressed" if finding.suppressed
            else "Baseline matched" if finding.baselined
            else "Active"
        )
        location = finding.path or "Repository-wide"
        if finding.line:
            location += f":{finding.line}"
        remediation = (
            f"<p><strong>Remediation guidance</strong><br>{escape(finding.remediation)}</p>"
            if finding.remediation else ""
        )
        ai_explanation = (
            f"<p><strong>Local AI explanation (review before acting)</strong><br>{escape(finding.ai_explanation)}</p>"
            if finding.ai_explanation else ""
        )
        finding_cards.append(
            '<article class="finding">'
            f'<div class="severity {severity_class}">{escape(severity)} · {escape(state)}</div>'
            f"<h3>{escape(finding.title)}</h3>"
            f'<p class="muted">{escape(location)} · {escape(finding.check)}</p>'
            f"<p>{escape(finding.message)}</p>"
            f"{remediation}"
            f"{ai_explanation}"
            f'<p class="muted"><code>{escape(finding.rule_id or "no-rule-id")}</code></p>'
            "</article>"
        )
    if not finding_cards:
        finding_cards.append('<p class="muted">No findings were produced by the selected checks.</p>')

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>RepoSentinel scan report</title>
<style>{_STYLES}</style>
</head>
<body>
<main>
<header>
<h1>RepoSentinel security report</h1>
<p class="muted">Target: {escape(result.target)}</p>
</header>
<section class="summary" aria-label="Scan summary">{metrics}</section>
<section class="checks">
<h2>Check status</h2>
<ul>{checks or "<li>No check status recorded.</li>"}</ul>
</section>
<section>
<h2>Findings ({len(result.findings)})</h2>
{"".join(finding_cards)}
</section>
<footer>Risk index is a heuristic triage aid, not a security certification. Findings require human review; a clean scan is not proof of security.</footer>
</main>
</body>
</html>
"""

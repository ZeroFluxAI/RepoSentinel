"""Self-contained, escaped HTML report rendering."""

from html import escape  # noqa: I001

from .attack_paths import build_attack_paths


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
.coverage { border: 1px solid #54758a; border-radius: .7rem; padding: 1rem; margin: 1rem 0; background: #182630; }
.coverage.incomplete { border-color: #d97777; }
.coverage.limited { border-color: #d6a64d; }
.coverage h2 { margin-top: 0; }
.coverage p { margin-bottom: 0; }
.finding { margin: .8rem 0; }
.attack-path { border-left: 4px solid #7a9; }
.finding h3 { margin: .3rem 0 .6rem; }
.severity { font-weight: 700; text-transform: uppercase; letter-spacing: .04em; }
.critical, .high { color: #ff8e8e; }
.warning { color: #ffd37b; }
.info { color: #9dd8ff; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; }
code { overflow-wrap: anywhere; }
footer { margin-top: 2rem; color: #a8bac6; font-size: .9rem; }
"""


def render_html(result, attack_paths=None) -> str:
    """Render a static HTML report; all finding-controlled text is HTML-escaped."""
    summary = result.to_dict()
    if attack_paths is None:
        attack_paths = build_attack_paths(result.findings)
    coverage = summary["scan_coverage"]
    risk_label = f"{summary['observed_risk_index']}/100 · {summary['observed_risk_rating']}"
    if coverage["state"] != "complete":
        risk_label += " · assessment inconclusive"
    metric_cards = [
        ("Observed risk index", risk_label),
        ("Total findings", summary["finding_count"]),
        ("Actionable", summary["actionable_count"]),
        ("Suppressed", summary["suppressed_count"]),
        ("Baseline matches", summary["baselined_count"]),
        ("Attack-path candidates", attack_paths["candidate_count"]),
    ]
    metrics = "".join(
        f'<div class="metric"><strong>{escape(str(value))}</strong>{escape(label)}</div>'
        for label, value in metric_cards
    )
    coverage_state = escape(str(coverage["state"]))
    coverage_banner = (
        f'<section class="coverage {coverage_state}" aria-label="Scan coverage">'
        f'<h2>Scan coverage: {coverage_state}</h2>'
        f'<p>{coverage["completed_percent"]}% coverage · '
        f'{coverage["checks_completed"]}/{coverage["checks_applicable"]} applicable checks completed. '
        f'{coverage["checks_skipped"]} skipped · {coverage["checks_partial"]} partial · '
        f'{coverage["checks_failed"]} errors · {coverage["checks_not_applicable"]} not applicable. '
        f'Missing statuses: {escape(", ".join(coverage["checks_missing"]) or "none")}. '
        f'{escape(str(coverage["note"]))}</p></section>'
    )

    breakdown_rows = "".join(
        "<tr>"
        f"<th scope='row'>{escape(str(check))}</th>"
        f"<td>{values['total']}</td>"
        f"<td>{values['actionable']}</td>"
        f"<td>{values['suppressed']}</td>"
        f"<td>{escape(', '.join(f'{severity}: {count}' for severity, count in values['by_severity'].items()))}</td>"
        "</tr>"
        for check, values in summary["finding_breakdown"].items()
    )
    breakdown_section = (
        '<section class="checks" aria-label="Finding breakdown">'
        "<h2>Findings by scanner</h2>"
        "<p class='muted'>Counts show reported findings, not unique vulnerabilities or exploitability.</p>"
        "<table><thead><tr><th scope='col'>Scanner</th><th scope='col'>Total</th>"
        "<th scope='col'>Actionable</th><th scope='col'>Suppressed</th>"
        "<th scope='col'>Severity</th></tr></thead>"
        f"<tbody>{breakdown_rows or '<tr><td colspan=5>No findings.</td></tr>'}</tbody></table>"
        "</section>"
    )

    checks = "".join(
        f"<li><code>{escape(str(name))}</code>: {escape(str(status))}</li>"
        for name, status in sorted(result.checks.items())
    )
    attack_cards = []
    for candidate in attack_paths["candidates"]:
        triage = candidate["triage"]
        evidence = "".join(
            "<li>"
            f"<strong>{escape(str(item['title']))}</strong> "
            f"<span class='muted'>({escape(str(item['check']))})</span>"
            f"<p class='muted'><code>{escape(str(item['fingerprint']))}</code></p>"
            f"{('<p><strong>Remediation:</strong> ' + escape(str(item['remediation'])) + '</p>') if item['remediation'] else ''}"
            "</li>"
            for item in candidate["evidence"]
        )
        guidance = "".join(
            f"<li>{escape(str(item))}</li>"
            for item in candidate["remediation_guidance"]
        )
        attack_cards.append(
            '<article class="finding attack-path">'
            f"<div class='severity'>{escape(str(triage['priority']))} priority · "
            f"{escape(str(triage['score']))}/100 · {escape(str(candidate['confidence']))} confidence</div>"
            f"<h3>{escape(str(candidate['title']))}</h3>"
            f"<p class='muted'>File: {escape(str(candidate['file']))}</p>"
            f"<p>Finding categories: {escape(', '.join(candidate['categories']))}</p>"
            f"<p>{escape(str(candidate['correlation_basis']))}</p>"
            f"<p class='muted'>{escape(str(triage['note']))}</p>"
            f"<details><summary>Evidence ({len(candidate['evidence'])} findings)</summary><ul>{evidence}</ul></details>"
            f"{('<details><summary>Consolidated remediation guidance</summary><ul>' + guidance + '</ul></details>') if guidance else ''}"
            "</article>"
        )
    if not attack_cards:
        attack_cards.append(
            '<p class="muted">No candidate chains were identified by the current correlation rules. '
            "This is not proof that the repository is secure.</p>"
        )
    attack_section = (
        '<section aria-label="Candidate attack paths">'
        f"<h2>Candidate attack paths ({attack_paths['candidate_count']})</h2>"
        '<p class="muted">Low-confidence co-location correlations, not confirmed exploit paths. '
        "Triage scores are heuristic prioritization aids, not probabilities.</p>"
        f"{''.join(attack_cards)}</section>"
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
        triage_hint = (
            f'<p class="muted"><strong>Triage hint:</strong> {escape(finding.triage_classification)}. '
            f'{escape(finding.triage_note or "")}</p>'
            if finding.triage_classification else ""
        )
        dependency_context = (
            '<p><strong>Dependency triage context</strong><br>'
            f'{escape(finding.dependency_ecosystem or "Unknown ecosystem")}: '
            f'{escape(finding.dependency_name or "Unknown package")}@'
            f'{escape(finding.dependency_version or "unknown")}. '
            f'Advisory: {escape(finding.advisory_id or "unknown")}. '
            f'Relationship: {escape(finding.dependency_relationship)}. '
            f'Reachability: {escape(finding.reachability_status)}. '
            f'Fixed versions in advisory: {escape(", ".join(finding.fixed_versions) or "none listed")}.</p>'
            if finding.dependency_name else ""
        )
        finding_cards.append(
            '<article class="finding">'
            f'<div class="severity {severity_class}">{escape(severity)} · {escape(state)}</div>'
            f"<h3>{escape(finding.title)}</h3>"
            f'<p class="muted">{escape(location)} · {escape(finding.check)}</p>'
            f"<p>{escape(finding.message)}</p>"
            f"{remediation}"
            f"{ai_explanation}"
            f"{triage_hint}"
            f"{dependency_context}"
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
{coverage_banner}
{breakdown_section}
<section class="checks">
<h2>Check status</h2>
<ul>{checks or "<li>No check status recorded.</li>"}</ul>
</section>
{attack_section}
<section>
<h2>Findings ({len(result.findings)})</h2>
{"".join(finding_cards)}
</section>
<footer>Risk index is a heuristic triage aid, not a security certification. Findings require human review; a clean scan is not proof of security.</footer>
</main>
</body>
</html>
"""

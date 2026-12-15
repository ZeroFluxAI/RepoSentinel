"""Command-line interface."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .ai_explain import explain_findings
from .attack_paths import build_attack_paths
from .baseline import apply_baseline, write_baseline
from .evidence import write_evidence
from .fix_preview import write_fix_previews
from .github_annotations import github_annotations
from .notifications import send_slack_summary
from .report_html import render_html
from .sbom import write_sbom
from .scanner import scan
from .spdx import write_spdx
from .trends import load_trend_input, snapshot_from_report, write_trends


def _sarif_report(result, attack_paths=None) -> dict:
    if attack_paths is None:
        attack_paths = build_attack_paths(result.findings)
    candidate_by_fingerprint = {}
    for candidate in attack_paths["candidates"]:
        for fingerprint in candidate["finding_fingerprints"]:
            candidate_by_fingerprint.setdefault(fingerprint, []).append(candidate)
    rules = {}
    sarif_results = []
    for finding in result.findings:
        rule_id = finding.rule_id or f"reposentinel/{finding.check}/{finding.title.lower().replace(' ', '-')}"
        level = (
            "error" if finding.severity in {"critical", "high"}
            else "note" if finding.severity == "info"
            else "warning"
        )
        rules.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": finding.title},
            "defaultConfiguration": {"level": level},
            **({"help": {"text": finding.remediation}} if finding.remediation else {}),
        })
        item = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": finding.message},
            "partialFingerprints": {"reposentinel/v1": finding.fingerprint},
        }
        properties = {}
        if finding.ai_explanation:
            properties["aiExplanation"] = finding.ai_explanation
        linked_candidates = candidate_by_fingerprint.get(finding.fingerprint, [])
        if linked_candidates:
            properties["attackPathCandidates"] = [
                {
                    "id": candidate["id"],
                    "confidence": candidate["confidence"],
                    "triageScore": candidate["triage"]["score"],
                    "priority": candidate["triage"]["priority"],
                    "file": candidate["file"],
                }
                for candidate in linked_candidates
            ]
        if properties:
            item["properties"] = properties
        if finding.path:
            location = {"physicalLocation": {"artifactLocation": {"uri": finding.path}}}
            if finding.line:
                location["physicalLocation"]["region"] = {"startLine": finding.line}
            item["locations"] = [location]
        if finding.baseline_checked and not finding.suppressed:
            item["baselineState"] = "unchanged" if finding.baselined else "new"
        if finding.suppressed:
            item["suppressions"] = [{
                "kind": "external",
                "justification": finding.suppression_reason or "Suppressed by repository policy.",
                "properties": {"expires": finding.suppression_expires},
            }]
        sarif_results.append(item)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "RepoSentinel", "informationUri": "https://github.com/ZeroFluxAI/RepoSentinel",
                                "rules": list(rules.values())}},
            "results": sarif_results,
            "properties": {
                "repoSentinelAttackPathAnalysis": {
                    "schemaVersion": attack_paths["schema_version"],
                    "candidateCount": attack_paths["candidate_count"],
                    "triageMethod": attack_paths["triage_method"],
                    "candidates": attack_paths["candidates"],
                    "limitations": attack_paths["limitations"],
                }
            },
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(prog="reposentinel", description="Scan a repository for common security risks.")
    parser.add_argument("command", nargs="?", choices=("scan",), default="scan", help="Command to run")
    parser.add_argument("target", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--local-only", action="store_true", help="Run only RepoSentinel's built-in policy checks")
    parser.add_argument("--profile", choices=("strict", "balanced", "baseline"), default="balanced", help="Select security policy profile")
    parser.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text", help="Output format")
    parser.add_argument("--output", help="Write report to a file instead of stdout")
    parser.add_argument("--sbom-output", help="Write a CycloneDX 1.5 SBOM from supported dependency manifests")
    parser.add_argument("--spdx-output", help="Write an SPDX 2.3 JSON SBOM from supported dependency manifests")
    parser.add_argument("--evidence-output", help="Write a scoped JSON security evidence bundle")
    parser.add_argument("--explain-with-ollama", action="store_true", help="Opt in to local-only AI explanations using Ollama")
    parser.add_argument("--ollama-model", default="qwen2.5:3b", help="Installed local Ollama model for --explain-with-ollama")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434", help="Loopback Ollama base URL; remote hosts are rejected")
    parser.add_argument("--trend-input", action="append", default=[], help="Previous JSON scan report to include in trend analysis; may be repeated")
    parser.add_argument("--trend-output", help="Write an offline trend summary including the current scan")
    parser.add_argument("--notify-slack", action="store_true", help="Opt in to a summary-only Slack notification using REPOSENTINEL_SLACK_WEBHOOK")
    parser.add_argument("--fix-preview", help="Write preview-only safe remediation diffs to a separate JSON artifact")
    parser.add_argument("--github-annotations", action="store_true", help="Emit escaped GitHub Actions annotations for new, unsuppressed findings")
    parser.add_argument("--image", action="append", default=[], help="Explicit container image to scan with Trivy; may be repeated")
    parser.add_argument("--baseline", help="Compare findings with a RepoSentinel baseline JSON file")
    parser.add_argument("--update-baseline", help="Write a baseline JSON file from current actionable findings")
    parser.add_argument("--fail-on-new", action="store_true", help="Return exit code 1 only for findings not present in --baseline")
    args = parser.parse_args()
    if args.local_only and args.image:
        parser.error("--image cannot be used with --local-only")
    if args.profile == "baseline":
        if not args.baseline:
            parser.error("--profile baseline requires --baseline")
        args.fail_on_new = True
    if args.fail_on_new and not args.baseline:
        parser.error("--fail-on-new requires --baseline")
    if args.trend_input and not args.trend_output:
        parser.error("--trend-input requires --trend-output")
    if args.baseline and args.update_baseline:
        parser.error("--baseline and --update-baseline cannot be used together")

    try:
        target = Path(args.target)
        result = scan(target, local_only=args.local_only, profile=args.profile, images=args.image)
        if args.baseline:
            baseline_count = apply_baseline(result, Path(args.baseline))
            print(f"Baseline matched: {baseline_count} findings", file=sys.stderr)
        if args.update_baseline:
            baseline_count = write_baseline(result, Path(args.update_baseline))
            print(f"Baseline written: {args.update_baseline} ({baseline_count} findings)", file=sys.stderr)
        if args.sbom_output:
            component_count = write_sbom(target, Path(args.sbom_output))
            print(f"CycloneDX SBOM written: {args.sbom_output} ({component_count} components)", file=sys.stderr)
        if args.spdx_output:
            package_count = write_spdx(target, Path(args.spdx_output))
            print(f"SPDX SBOM written: {args.spdx_output} ({package_count} packages)", file=sys.stderr)
        if args.explain_with_ollama:
            explained = explain_findings(result, args.ollama_model, args.ollama_url)
            print(f"Local AI explanations added: {explained}", file=sys.stderr)
        if args.trend_output:
            snapshots = [load_trend_input(Path(path)) for path in args.trend_input]
            snapshots.append(snapshot_from_report(result.to_dict(), "current"))
            snapshot_count = write_trends(snapshots, Path(args.trend_output))
            print(f"Trend report written: {args.trend_output} ({snapshot_count} snapshots)", file=sys.stderr)
        if args.evidence_output:
            evidence_count = write_evidence(result, Path(args.evidence_output))
            print(f"Evidence bundle written: {args.evidence_output} ({evidence_count} findings)", file=sys.stderr)
        if args.fix_preview:
            preview_count = write_fix_previews(target, result, Path(args.fix_preview))
            print(f"Fix previews written: {args.fix_preview} ({preview_count} previews)", file=sys.stderr)
    except (OSError, ValueError, TypeError, RuntimeError, TimeoutError, subprocess.TimeoutExpired) as exc:
        print(f"RepoSentinel error: {exc}", file=sys.stderr)
        return 2

    attack_paths = build_attack_paths(result.findings)

    if args.format == "json":
        report = result.to_dict()
        report["attack_paths"] = attack_paths
        rendered = json.dumps(report, indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(_sarif_report(result, attack_paths), indent=2)
    elif args.format == "html":
        rendered = render_html(result, attack_paths=attack_paths)
    else:
        lines = [f"RepoSentinel scan: {result.target}", "", "Checks:"]
        lines.extend(f"  - {name}: {status}" for name, status in result.checks.items())
        summary = result.to_dict()
        lines.extend([
            "",
            f"Findings: {len(result.findings)}",
            f"Actionable: {summary['actionable_count']}; suppressed: {summary['suppressed_count']}; baseline matches: {summary['baselined_count']}",
            f"Observed risk index: {summary['observed_risk_index']}/100 ({summary['observed_risk_rating']})",
            f"Attack-path candidates: {attack_paths['candidate_count']}",
        ])
        for candidate in attack_paths["candidates"]:
            triage = candidate["triage"]
            lines.append(
                f"  [CANDIDATE {triage['priority'].upper()} · {triage['score']}/100] "
                f"{candidate['file']} ({candidate['confidence']} confidence)"
            )
        for item in result.findings:
            location = f" ({item.path}:{item.line})" if item.path and item.line else (f" ({item.path})" if item.path else "")
            state = "SUPPRESSED" if item.suppressed else item.severity.upper()
            lines.append(f"  [{state}] {item.title}{location}")
            lines.append(f"    {item.message}")
            if item.remediation:
                lines.append(f"    Fix guidance: {item.remediation}")
            if item.ai_explanation:
                lines.append(f"    Local AI explanation (review before acting): {item.ai_explanation}")
            if item.suppressed:
                lines.append(f"    Reason: {item.suppression_reason} (expires {item.suppression_expires})")
        rendered = "\n".join(lines)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.github_annotations:
        for annotation in github_annotations(result, attack_paths):
            print(annotation)

    if args.notify_slack:
        try:
            send_slack_summary(result, attack_paths=attack_paths)
            print("Slack summary notification sent.", file=sys.stderr)
        except (OSError, ValueError, TypeError, RuntimeError, TimeoutError) as exc:
            print(f"RepoSentinel notification error: {exc}", file=sys.stderr)
            return 2

    if args.fail_on_new:
        return 1 if any(
            item.severity.lower() != "info" and not item.suppressed and not item.baselined
            for item in result.findings
        ) else 0
    return 1 if result.has_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

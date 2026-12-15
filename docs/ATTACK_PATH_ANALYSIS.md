# Attack-Path Candidate Analysis

RepoSentinel can group a small set of supported findings into candidate risk correlations. These are triage aids, not confirmed attack paths.

## Current correlation rules

The current implementation groups findings only when they share the same normalized source-file path. It currently recognizes these category pairs:

- Terraform exposure plus Terraform IAM privilege findings.
- Secret-detection findings plus supported privilege findings (for example, a Dockerfile running as root).

Dependency findings are classified for future analysis but are not joined to unrelated infrastructure or application findings. Findings in different files are not joined by the current rules.

A shared file path is weak co-location evidence. It does not prove that two resources are connected, reachable, exploitable, or part of the same runtime system. RepoSentinel does not execute the scanned repository or perform exploitation as part of this analysis.

## Suppression and baselines

Suppressed findings are excluded from candidate construction. Baselined findings remain eligible and are marked in the evidence so that historical acceptance does not hide their presence.

## Triage score

Each candidate receives a deterministic heuristic score from 0 to 100:

1. Start with the highest severity represented in the evidence: critical 100, high 80, warning 55, low 30, info 10.
2. Add 8 points for each additional distinct finding category, capped at 10 bonus points.
3. Cap the final score at 100.

Priority labels are critical (90-100), high (75-89), moderate (50-74), and low (0-49).

The score is not a probability, CVSS score, exploitability estimate, or security certification. It does not account for business criticality, asset exposure, runtime topology, compensating controls, or verified exploit conditions. Human review is required.

## Output surfaces

- JSON includes attack_paths, its schema version, candidate evidence, triage metadata, remediation guidance, and limitations.
- SARIF remains version 2.1.0. Individual SARIF results carry attackPathCandidates properties when their fingerprints support a candidate. Run-level properties contain the candidate analysis summary and evidence.
- HTML reports display candidate priority, score, categories, evidence, and existing remediation guidance.
- Text output includes the candidate count and concise priority lines.
- GitHub Actions annotations include a separate, escaped priority annotation for candidates with at least one non-baselined evidence finding. Candidates supported only by baseline findings are omitted, and file paths are emitted only when they resolve inside the scanned repository.
- Opt-in Slack summaries include only the candidate count and highest candidate priority/score. Candidate paths, titles, fingerprints, and evidence are never included.

Candidate IDs are deterministic for the same normalized file path and evidence fingerprints. The legacy stages field is retained for compatibility; consumers should prefer categories, because the categories do not represent a verified chronological attack sequence.

## Example commands

Generate a JSON report with candidate analysis:

    reposentinel scan . --format json --output reposentinel-report.json

Generate a SARIF 2.1.0 report for code-scanning ingestion:

    reposentinel scan . --format sarif --output reposentinel.sarif

Generate a self-contained HTML report:

    reposentinel scan . --format html --output reposentinel-report.html

The normal scan exit-code behavior is unchanged: findings can still cause exit code 1. Review the report and candidate evidence before taking remediation action.

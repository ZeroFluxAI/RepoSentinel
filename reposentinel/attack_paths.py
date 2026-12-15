"""Conservative, evidence-backed candidate risk correlation and triage."""

import hashlib
import json
from collections import defaultdict

_CATEGORY_ORDER = ("exposure", "privilege", "dependency", "secret")
_CHAIN_PAIRS = {
    ("exposure", "privilege"),
    ("secret", "privilege"),
}
_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "warning": 2,
    "high": 3,
    "critical": 4,
}
_TRIAGE_BASE = {
    "critical": 100,
    "high": 80,
    "warning": 55,
    "low": 30,
    "info": 10,
}


def _category(finding):
    """Classify findings only when scanner and rule identifiers agree."""
    rule = (finding.rule_id or "").lower()
    check = (finding.check or "").lower()
    expected_checks = {
        "terraform/": "terraform-policy",
        "kubernetes/": "kubernetes-policy",
        "workflow/": "workflow-policy",
        "dockerfile/": "dockerfile-policy",
    }
    for prefix, expected_check in expected_checks.items():
        if rule.startswith(prefix) and check != expected_check:
            return None

    if check == "terraform-policy":
        if rule.startswith((
            "terraform/aws-public-ingress/",
            "terraform/azure-public-ingress/",
            "terraform/gcp-public-ingress/",
            "terraform/aws-public-ip/",
            "terraform/aws-rds-public/",
            "terraform/s3-public-acl/",
        )):
            return "exposure"
        if rule.startswith("terraform/aws-iam-wildcard/"):
            return "privilege"

    if check == "kubernetes-policy" and rule.startswith((
        "kubernetes/privileged/",
        "kubernetes/privilege-escalation/",
    )):
        return "privilege"
    if check == "workflow-policy" and (
        rule.startswith("workflow/job-write-all/") or rule == "workflow/write-all"
    ):
        return "privilege"
    if check == "dockerfile-policy" and rule == "dockerfile/user-root":
        return "privilege"
    if check in {"pip-audit", "npm-audit", "osv-scanner", "trivy-image"}:
        return "dependency"
    if check in {"gitleaks", "gitleaks-history"}:
        return "secret"
    return None


def _triage(evidence, categories):
    """Return a transparent heuristic score; never an exploitability probability."""
    highest = max(
        (item.severity.lower() for item in evidence),
        key=lambda severity: _SEVERITY_RANK.get(severity, -1),
    )
    base = _TRIAGE_BASE.get(highest, 10)
    corroboration_bonus = min(10, max(0, len(categories) - 1) * 8)
    score = min(100, base + corroboration_bonus)
    priority = (
        "critical" if score >= 90
        else "high" if score >= 75
        else "moderate" if score >= 50
        else "low"
    )
    return {
        "score": score,
        "priority": priority,
        "method": "highest-severity-base-plus-category-diversity-v1",
        "severity_base": base,
        "category_diversity_bonus": corroboration_bonus,
        "note": (
            "Heuristic triage score only. It is not a probability, exploitability "
            "estimate, or proof that the findings are connected."
        ),
    }


def build_attack_paths(findings):
    """Build low-confidence candidates from findings sharing a source file.

    Shared file location is weak co-location evidence only. It does not establish
    resource connectivity, reachability, or exploitability.
    """
    by_path = defaultdict(lambda: defaultdict(list))
    for finding in findings:
        if finding.suppressed or not finding.path:
            continue
        category = _category(finding)
        if category is None:
            continue
        path = finding.path.replace("\\", "/")
        by_path[path][category].append(finding)

    candidates = []
    for path, categories in sorted(by_path.items()):
        present = set(categories)
        valid_pairs = [
            pair for pair in _CHAIN_PAIRS
            if pair[0] in present and pair[1] in present
        ]
        if not valid_pairs:
            continue

        selected_categories = sorted(
            {category for pair in valid_pairs for category in pair},
            key=_CATEGORY_ORDER.index,
        )
        evidence = [
            finding
            for category in selected_categories
            for finding in categories[category]
        ]
        evidence.sort(key=lambda item: (
            item.fingerprint,
            item.check,
            item.rule_id or "",
            item.severity.lower(),
            item.title,
            item.path or "",
            item.line or 0,
            item.remediation or "",
            item.baselined,
        ))

        fingerprints = sorted({item.fingerprint for item in evidence})
        identity = json.dumps(
            [path, fingerprints],
            separators=(",", ":"),
            ensure_ascii=True,
        )
        candidate_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        highest = max(
            evidence,
            key=lambda item: (
                _SEVERITY_RANK.get(item.severity.lower(), -1),
                item.severity.lower(),
                item.fingerprint,
            ),
        )
        evidence_items = [
            {
                "fingerprint": item.fingerprint,
                "check": item.check,
                "rule_id": item.rule_id,
                "severity": item.severity,
                "title": item.title,
                "path": item.path,
                "line": item.line,
                "baselined": item.baselined,
                "remediation": item.remediation,
            }
            for item in evidence
        ]
        triage = _triage(evidence, selected_categories)
        candidates.append({
            "id": candidate_id,
            "title": "Co-located security risk candidate",
            "confidence": "low",
            "severity": highest.severity.lower(),
            "file": path,
            "categories": selected_categories,
            # Retained for compatibility with the initial candidate schema.
            "stages": selected_categories,
            "triage": triage,
            "finding_fingerprints": fingerprints,
            "evidence": evidence_items,
            "remediation_guidance": sorted({
                item.remediation for item in evidence if item.remediation
            }),
            "correlation_basis": (
                "The findings share the same normalized file path. This is a weak "
                "association, not proof that the resources are connected or reachable."
            ),
        })

    candidates.sort(key=lambda item: (item["file"], item["id"]))
    return {
        "schema_version": 2,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "triage_method": {
            "version": 1,
            "severity_base": dict(_TRIAGE_BASE),
            "category_diversity_bonus_per_additional_category": 8,
            "category_diversity_bonus_cap": 10,
            "score_cap": 100,
            "priority_thresholds": {
                "critical": 90,
                "high": 75,
                "moderate": 50,
                "low": 0,
            },
            "limitations": [
                "The score is a heuristic triage aid, not a probability.",
                "Shared file location is not proof of resource connectivity.",
                "No exploitability or network reachability is tested.",
            ],
        },
        "limitations": [
            "Candidates are not confirmed attack paths.",
            "Shared file location does not prove resource connectivity.",
            "No exploitability or network reachability is tested.",
            "Dependency findings are classified but are not linked to unrelated source files.",
            "Suppressed findings are excluded; baseline findings are retained.",
        ],
    }

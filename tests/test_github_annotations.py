from reposentinel.github_annotations import github_annotations
from reposentinel.models import Finding, ScanResult


def test_github_annotation_escapes_properties_and_message(tmp_path):
    source = tmp_path / "folder with spaces" / "main.py"
    finding = Finding(
        "semgrep",
        "high",
        "Title: 50%, comma",
        "First line\nSecond line",
        str(source),
        9,
        "python.test",
        remediation="Use the safer API.",
    )
    result = ScanResult(target=str(tmp_path), findings=[finding])
    annotation = github_annotations(result)[0]
    assert annotation.startswith(
        '::error file="folder with spaces/main.py",line=9,title="Title%3A 50%25%2C comma"::'
    )
    assert "First line%0ASecond line%0AFix guidance: Use the safer API." in annotation


def test_github_annotations_skip_suppressed_and_baselined_findings(tmp_path):
    result = ScanResult(target=str(tmp_path), findings=[
        Finding("semgrep", "high", "Suppressed", "Ignore.", suppressed=True),
        Finding("semgrep", "high", "Known", "Already tracked.", baselined=True),
        Finding("semgrep", "warning", "New", "Review this."),
    ])
    annotations = github_annotations(result)
    assert len(annotations) == 1
    assert "New" in annotations[0]



def test_github_annotations_include_candidate_risk_summary(tmp_path):
    source = tmp_path / "infra" / "main.tf"
    result = ScanResult(target=str(tmp_path), findings=[
        Finding(
            "terraform-policy", "high", "Public ingress", "Restrict ingress.",
            str(source), 4, "terraform/aws-public-ingress/web/0",
        ),
        Finding(
            "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
            str(source), 8, "terraform/aws-iam-wildcard/admin/0",
        ),
    ])
    annotations = github_annotations(result)
    candidate = next(item for item in annotations if "Risk candidate" in item)
    assert candidate.startswith(
        '::error file="infra/main.tf",line=4,title="Risk candidate '
    )
    assert "high priority (88/100)" in candidate
    assert "Categories: exposure, privilege." in candidate
    assert "does not prove resource connectivity" in candidate


def test_github_annotations_skip_candidates_with_only_baselined_evidence(tmp_path):
    source = tmp_path / "infra" / "main.tf"
    result = ScanResult(target=str(tmp_path), findings=[
        Finding(
            "terraform-policy", "high", "Public ingress", "Restrict ingress.",
            str(source), 4, "terraform/aws-public-ingress/web/0", baselined=True,
        ),
        Finding(
            "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
            str(source), 8, "terraform/aws-iam-wildcard/admin/0", baselined=True,
        ),
    ])
    assert not any("Risk candidate" in item for item in github_annotations(result))


def test_github_annotations_do_not_emit_paths_outside_repository(tmp_path):
    outside = tmp_path.parent / "outside.tf"
    result = ScanResult(target=str(tmp_path), findings=[
        Finding(
            "terraform-policy", "high", "Public ingress", "Restrict ingress.",
            str(outside), 4, "terraform/aws-public-ingress/web/0",
        ),
        Finding(
            "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
            str(outside), 8, "terraform/aws-iam-wildcard/admin/0",
        ),
    ])
    annotations = github_annotations(result)
    assert len(annotations) == 2
    assert not any("Risk candidate" in item for item in annotations)
    assert all(str(outside) not in item for item in annotations)
    assert all('file="' not in item for item in annotations)



def test_cli_emits_candidate_annotations_when_requested(monkeypatch, capsys, tmp_path):
    import sys

    from reposentinel import cli

    source = tmp_path / "infra" / "main.tf"
    result = ScanResult(target=str(tmp_path), findings=[
        Finding(
            "terraform-policy", "high", "Public ingress", "Restrict ingress.",
            str(source), 4, "terraform/aws-public-ingress/web/0",
        ),
        Finding(
            "terraform-policy", "high", "Wildcard IAM", "Restrict IAM.",
            str(source), 8, "terraform/aws-iam-wildcard/admin/0",
        ),
    ])
    monkeypatch.setattr(cli, "scan", lambda *args, **kwargs: result)
    monkeypatch.setattr(
        sys,
        "argv",
        ["reposentinel", "scan", str(tmp_path), "--local-only", "--github-annotations"],
    )
    assert cli.main() == 1
    output = capsys.readouterr().out
    assert "Attack-path candidates: 1" in output
    assert "Risk candidate" in output
    assert "high priority (88/100)" in output

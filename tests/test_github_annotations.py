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

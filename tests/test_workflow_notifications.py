from pathlib import Path

import yaml


def _workflow(root, name):
    path = root / ".github" / "workflows" / name
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_ci_failure_notification_is_main_only_read_only_and_secret_gated():
    root = Path(__file__).resolve().parents[1]
    job = _workflow(root, "ci.yml")["jobs"]["notify-failure"]
    assert job["needs"] == ["test", "build", "windows-smoke"]
    assert "failure()" in job["if"]
    assert "github.event_name != 'pull_request'" in job["if"]
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert job["permissions"] == {"contents": "read"}
    assert all("uses" not in step for step in job["steps"])
    step = job["steps"][0]
    assert "REPOSENTINEL_SLACK_WEBHOOK" in step["env"]["SLACK_WEBHOOK"]
    assert "hooks.slack.com" in step["run"]
    assert "RejectRedirects" in step["run"]


def test_security_failure_notification_waits_for_all_security_jobs():
    root = Path(__file__).resolve().parents[1]
    job = _workflow(root, "security.yml")["jobs"]["notify-failure"]
    assert set(job["needs"]) == {
        "scan", "upload-sarif", "gitleaks", "osv-scan", "osv-toolchain-advisory"
    }
    assert "failure()" in job["if"]
    assert "github.event_name != 'pull_request'" in job["if"]
    assert job["permissions"] == {"contents": "read"}
    assert all("uses" not in step for step in job["steps"])


def test_ci_builds_and_smoke_tests_distributions_after_the_test_matrix():
    root = Path(__file__).resolve().parents[1]
    jobs = _workflow(root, "ci.yml")["jobs"]
    build = jobs["build"]
    assert build["needs"] == ["test"]
    assert build["permissions"] == {"contents": "read"}
    names = {step["name"] for step in build["steps"]}
    assert {"Build wheel and source distribution", "Install built wheel and smoke-test CLI"} <= names


def test_security_workflow_uses_pinned_official_osv_scanner_reusable_workflow():
    root = Path(__file__).resolve().parents[1]
    workflow = _workflow(root, "security.yml")
    job = workflow["jobs"]["osv-scan"]
    assert job["uses"] == (
        "google/osv-scanner-action/.github/workflows/osv-scanner-reusable.yml@"
        "32d3cd482bdadfb38b186c0ad1b031902d55d932"
    )
    assert job["with"]["fail-on-vuln"] is True
    assert job["with"]["scan-args"].strip() == "--lockfile=requirements.txt"
    assert job["permissions"] == {
        "actions": "read", "contents": "read", "security-events": "write"
    }


def test_ci_security_scanner_toolchain_uses_exact_reviewable_pins():
    root = Path(__file__).resolve().parents[1]
    pins = (root / "requirements-security.txt").read_text(encoding="utf-8")
    assert "pip-audit==2.10.1" in pins.splitlines()
    assert "semgrep==1.190.0" in pins.splitlines()
    workflow = _workflow(root, "security.yml")
    install = next(step for step in workflow["jobs"]["scan"]["steps"] if step.get("name") == "Install RepoSentinel and scanners")
    assert "requirements-security.txt" in install["run"]


def test_security_workflow_reports_scanner_toolchain_advisories_without_hiding_them():
    root = Path(__file__).resolve().parents[1]
    workflow = _workflow(root, "security.yml")
    job = workflow["jobs"]["osv-toolchain-advisory"]
    assert job["uses"] == (
        "google/osv-scanner-action/.github/workflows/osv-scanner-reusable.yml@"
        "32d3cd482bdadfb38b186c0ad1b031902d55d932"
    )
    assert job["with"]["scan-args"].strip() == "--lockfile=requirements-security.txt"
    assert job["with"]["fail-on-vuln"] is False
    assert job["permissions"] == {
        "actions": "read", "contents": "read", "security-events": "write"
    }

from pathlib import Path

from reposentinel.config import load_config


def test_defaults_are_available_without_config(tmp_path: Path):
    config = load_config(tmp_path)
    assert config["checks"]["local_policy"] is True
    assert config["policy"]["reject_write_all_workflow_permissions"] is True


def test_user_config_overrides_defaults(tmp_path: Path):
    (tmp_path / ".reposentinel.toml").write_text(
        '[checks]\nsemgrep = false\n', encoding="utf-8"
    )
    config = load_config(tmp_path)
    assert config["checks"]["semgrep"] is False
    assert config["checks"]["gitleaks"] is True


def test_policy_profiles_select_expected_strictness(tmp_path: Path):
    assert load_config(tmp_path, "strict")["policy"]["strict_mode"] is True
    assert load_config(tmp_path, "balanced")["policy"]["strict_mode"] is False
    assert load_config(tmp_path, "baseline")["policy"]["strict_mode"] is False



def test_remote_scan_can_ignore_repository_supplied_overrides(tmp_path: Path):
    (tmp_path / ".reposentinel.toml").write_text(
        '[checks]\nlocal_policy = false\n[policy]\nrequire_explicit_workflow_permissions = false\n',
        encoding="utf-8",
    )
    config = load_config(tmp_path, respect_repository_config=False)
    assert config["checks"]["local_policy"] is True
    assert config["policy"]["require_explicit_workflow_permissions"] is True

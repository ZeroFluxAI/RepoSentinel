from reposentinel.scanner import _terraform_files


def test_terraform_discovery_prunes_generated_and_dependency_directories(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text("resource {}", encoding="utf-8")
    for directory in ("node_modules", ".git", ".terraform", ".venv", "dist", "vendor"):
        nested = tmp_path / directory / "nested"
        nested.mkdir(parents=True)
        (nested / "ignored.tf").write_text("resource {}", encoding="utf-8")
    found = _terraform_files(tmp_path)
    assert found == [tmp_path / "infra" / "main.tf"]


def test_terraform_discovery_keeps_nested_real_infrastructure(tmp_path):
    expected = tmp_path / "platform" / "network" / "main.tf"
    expected.parent.mkdir(parents=True)
    expected.write_text("resource {}", encoding="utf-8")
    assert _terraform_files(tmp_path) == [expected]

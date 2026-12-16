from pathlib import Path
import zipfile

import pytest

from reposentinel.github_source import _safe_extract, parse_github_repository_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/acme/service", ("acme", "service", None)),
        ("https://github.com/acme/service.git", ("acme", "service", None)),
        ("https://github.com/acme/service/tree/main", ("acme", "service", "main")),
        ("https://github.com/acme/service/tree/feature/security/fix", ("acme", "service", "feature/security/fix")),
    ],
)
def test_parse_github_repository_url(url, expected):
    assert parse_github_repository_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/acme/service",
        "https://evil.example/acme/service",
        "https://github.com/acme",
        "https://github.com/acme/service/pull/1",
        "https://user:password@github.com/acme/service",
        "https://github.com/acme/service?token=secret",
        "https://github.com/acme/service#readme",
    ],
)
def test_rejects_unsupported_github_urls(url):
    with pytest.raises(ValueError):
        parse_github_repository_url(url)


def test_safe_extract_strips_archive_root_and_skips_git_metadata(tmp_path):
    archive_path = tmp_path / "repo.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("service-main/README.md", "hello")
        archive.writestr("service-main/.git/config", "private metadata")
        archive.writestr("service-main/src/app.py", "print('safe')")
    destination = tmp_path / "out"
    destination.mkdir()
    with zipfile.ZipFile(archive_path) as archive:
        count = _safe_extract(archive, destination)
    assert count == 2
    assert (destination / "README.md").read_text() == "hello"
    assert (destination / "src/app.py").is_file()
    assert not (destination / ".git").exists()


def test_safe_extract_rejects_path_traversal(tmp_path):
    archive_path = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../escape.txt", "bad")
    destination = tmp_path / "out"
    destination.mkdir()
    with zipfile.ZipFile(archive_path) as archive:
        with pytest.raises(ValueError, match="unsafe path"):
            _safe_extract(archive, destination)
    assert not (tmp_path / "escape.txt").exists()

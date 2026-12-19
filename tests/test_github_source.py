import zipfile
from pathlib import Path

import pytest

from reposentinel.github_source import (
    _safe_extract,
    _SafeRedirectHandler,
    download_github_repository,
    parse_github_repository_url,
    remove_untrusted_scanner_configuration,
)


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
    with zipfile.ZipFile(archive_path) as archive, pytest.raises(ValueError, match="unsafe path"):
        _safe_extract(archive, destination)
    assert not (tmp_path / "escape.txt").exists()



def test_untrusted_scanner_configuration_is_removed_from_snapshot(tmp_path):
    names = (".reposentinel.toml", ".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".osv-scanner.toml")
    for name in names:
        (tmp_path / name).write_text("disable = true", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("print('ok')", encoding="utf-8")
    (tmp_path / "src" / ".semgrepignore").write_text("*", encoding="utf-8")
    (tmp_path / "src" / ".gitleaksignore").write_text("*", encoding="utf-8")
    removed = remove_untrusted_scanner_configuration(tmp_path)
    assert set(removed) == set(names) | {"src/.semgrepignore", "src/.gitleaksignore"}
    assert all(not (tmp_path / name).exists() for name in names)
    assert not (tmp_path / "src" / ".semgrepignore").exists()
    assert not (tmp_path / "src" / ".gitleaksignore").exists()
    assert (tmp_path / "src" / "main.py").is_file()



def test_github_archive_redirect_does_not_forward_private_token():
    from urllib.request import Request

    request = Request("https://api.github.com/repos/acme/service/zipball")
    request.add_header("Authorization", "Bearer temporary-secret")
    redirected = _SafeRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://codeload.github.com/acme/service/legacy.zip",
    )
    assert redirected is not None
    assert redirected.get_header("Authorization") is None


def test_github_token_rejects_newline_before_network_access(tmp_path):
    with pytest.raises(ValueError, match="token is invalid"):
        download_github_repository(
            "https://github.com/acme/service",
            tmp_path,
            "token-with-newline\r\nforbidden",
        )


def test_github_branch_path_traversal_is_rejected():
    with pytest.raises(ValueError, match="invalid branch"):
        parse_github_repository_url("https://github.com/acme/service/tree/feature/../evil")



def test_github_archive_redirect_rejects_untrusted_hosts():
    from urllib.error import HTTPError
    from urllib.request import Request

    request = Request("https://api.github.com/repos/acme/service/zipball")
    with pytest.raises(HTTPError, match="redirect host is not allowed"):
        _SafeRedirectHandler().redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "http://127.0.0.1/private",
        )

def test_untrusted_scanner_configuration_removal_fails_closed(tmp_path, monkeypatch):
    config = tmp_path / ".semgrepignore"
    config.write_text("*", encoding="utf-8")
    original_unlink = Path.unlink

    def deny_config_unlink(path, *args, **kwargs):
        if path.name == ".semgrepignore":
            raise PermissionError("simulated locked file")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", deny_config_unlink)
    with pytest.raises(ValueError, match="Could not remove untrusted scanner configuration"):
        remove_untrusted_scanner_configuration(tmp_path)
    assert config.is_file()


"""Safe, bounded download of GitHub repository snapshots for local scanning."""

from __future__ import annotations

import os
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

_MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
_MAX_FILES = 25_000
_ALLOWED_REDIRECT_HOSTS = {"codeload.github.com", "github.com"}


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never forward a GitHub token when an archive request redirects off api.github.com."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in _ALLOWED_REDIRECT_HOSTS
            or parsed.port not in (None, 443)
            or parsed.username
            or parsed.password
        ):
            raise urllib.error.HTTPError(
                req.full_url, code, "GitHub archive redirect host is not allowed.", headers, fp
            )
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            old_host = urllib.parse.urlsplit(req.full_url).hostname
            if old_host != parsed.hostname:
                redirected.remove_header("Authorization")
                redirected.unredirected_hdrs.pop("Authorization", None)
        return redirected


def parse_github_repository_url(value: str) -> tuple[str, str, str | None]:
    """Accept a GitHub repository URL, optionally pinned to a branch in /tree/<ref>."""
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError("Enter a valid GitHub repository URL.")
    parsed = urllib.parse.urlsplit(value.strip())
    if parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.port not in (None, 443):
        raise ValueError("Only https://github.com/OWNER/REPOSITORY URLs are supported.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Remove credentials, query parameters, and fragments from the repository URL.")
    parts = [urllib.parse.unquote(part) for part in parsed.path.strip("/").split("/") if part]
    if len(parts) < 2 or (len(parts) > 2 and (len(parts) < 4 or parts[2] != "tree")):
        raise ValueError("Use a repository URL or a branch URL ending in /tree/BRANCH.")
    owner, repository = parts[:2]
    ref = "/".join(parts[3:]) if len(parts) > 2 else None
    for item in (owner, repository):
        if item in {"", ".", ".."} or any(char in item for char in ("\x00", "\r", "\n", "/", "\\")):
            raise ValueError("The GitHub repository URL contains an invalid owner or repository name.")
    if ref and (
        any(part in {"", ".", ".."} for part in ref.split("/"))
        or any(char in ref for char in ("\x00", "\r", "\n", "\\"))
    ):
        raise ValueError("The GitHub repository URL contains an invalid branch name.")
    repository = repository.removesuffix(".git")
    if not owner or not repository:
        raise ValueError("The GitHub repository URL is incomplete.")
    return owner, repository, ref


def _safe_extract(archive: zipfile.ZipFile, destination: Path) -> int:
    total = 0
    count = 0
    members = archive.infolist()
    if len(members) > _MAX_FILES:
        raise ValueError(f"Repository archive contains more than {_MAX_FILES:,} entries.")
    for member in members:
        name = member.filename.replace("\\", "/")
        path = Path(name)
        if (
            not path.parts
            or path.is_absolute()
            or any(part in {"", ".", ".."} for part in path.parts)
            or (path.parts and ":" in path.parts[0])
        ):
            raise ValueError("GitHub archive contains an unsafe path; extraction was stopped.")
        mode = member.external_attr >> 16
        if stat.S_ISLNK(mode):
            continue
        if member.is_dir():
            continue
        file_type = stat.S_IFMT(mode)
        if file_type not in {0, stat.S_IFREG}:
            continue
        if any(part.lower() == ".git" for part in path.parts):
            continue
        count += 1
        total += member.file_size
        if count > _MAX_FILES or total > _MAX_EXTRACTED_BYTES:
            raise ValueError("Repository archive exceeds the safe extraction limits.")
        if member.file_size > _MAX_EXTRACTED_BYTES:
            raise ValueError("A file in the repository archive exceeds the safe extraction limit.")
        target = destination.joinpath(*path.parts[1:]) if len(path.parts) > 1 else destination / path.name
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as source, target.open("wb") as output:
            remaining = member.file_size
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("GitHub archive ended unexpectedly.")
                output.write(chunk)
                remaining -= len(chunk)
    return count


def remove_untrusted_scanner_configuration(root: Path) -> list[str]:
    """Remove target-controlled scanner overrides throughout a GitHub snapshot."""
    names = {
        ".reposentinel.toml",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".semgrepignore",
        ".osv-scanner.toml",
    }
    excluded = {
        ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
        ".terraform", ".tox", ".next", ".nuxt", ".turbo", ".cache",
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
        "coverage", "dist", "build", "target", "out", "vendor", "site-packages",
    }
    removed = []
    for current, directories, filenames in os.walk(root):
        directories[:] = sorted(
            name for name in directories
            if name not in excluded and not (Path(current) / name).is_symlink()
        )
        for name in sorted(names.intersection(filenames)):
            candidate = Path(current) / name
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    candidate.unlink()
                    removed.append(candidate.relative_to(root).as_posix())
            except OSError as exc:
                relative = candidate.relative_to(root).as_posix()
                raise ValueError(
                    f"Could not remove untrusted scanner configuration: {relative}"
                ) from exc
    return sorted(removed)


def download_github_repository(url: str, destination: Path, token: str | None = None) -> dict:
    """Download a GitHub ZIP snapshot without invoking Git or executing repository code."""
    owner, repository, ref = parse_github_repository_url(url)
    if token is not None and (
        not isinstance(token, str)
        or len(token) > 512
        or not token.isascii()
        or any(ord(char) < 33 or ord(char) == 127 for char in token)
    ):
        raise ValueError("The GitHub token is invalid.")
    suffix = f"/{urllib.parse.quote(ref, safe='')}" if ref else ""
    endpoint = (
        f"https://api.github.com/repos/{urllib.parse.quote(owner, safe='')}/"
        f"{urllib.parse.quote(repository, safe='')}/zipball{suffix}"
    )
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "RepoSentinel-local-scanner",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    request = urllib.request.Request(endpoint, headers=headers)
    try:
        with opener.open(request, timeout=45) as response:
            final_url = urllib.parse.urlsplit(response.geturl())
            final_host = final_url.hostname
            if final_url.scheme != "https" or final_host not in _ALLOWED_REDIRECT_HOSTS:
                raise ValueError("GitHub redirected the archive request to an unexpected host.")
            length = response.headers.get("Content-Length")
            if length and int(length) > _MAX_ARCHIVE_BYTES:
                raise ValueError("GitHub repository archive is larger than the 100 MB download limit.")
            with tempfile.NamedTemporaryFile(prefix="reposentinel-github-", suffix=".zip", delete=False) as stream:
                archive_path = Path(stream.name)
                downloaded = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > _MAX_ARCHIVE_BYTES:
                        raise ValueError("GitHub repository archive exceeded the 100 MB download limit.")
                    stream.write(chunk)
    except ValueError:
        try:
            archive_path.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass
        raise
    except urllib.error.HTTPError as exc:
        try:
            archive_path.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass
        if exc.code in {401, 403}:
            raise ValueError("GitHub access was denied. Check that the repository is accessible and the token has read-only Contents access.") from exc
        if exc.code == 404:
            raise ValueError("GitHub repository or selected branch was not found, or private-repository access is missing.") from exc
        raise ValueError(f"GitHub archive download failed with HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        try:
            archive_path.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass
        raise ValueError("Could not download the GitHub repository. Check the network connection and try again.") from exc

    try:
        with zipfile.ZipFile(archive_path) as archive:
            files = _safe_extract(archive, destination)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("GitHub returned an invalid repository archive.") from exc
    finally:
        try:
            archive_path.unlink(missing_ok=True)
        except OSError:
            pass
    if files == 0:
        raise ValueError("The selected GitHub repository contains no scannable files.")
    return {"owner": owner, "repository": repository, "ref": ref, "files_downloaded": files}

"""Loopback-only web interface for the RepoSentinel scanner."""

from __future__ import annotations

import json
import mimetypes
import shutil
import subprocess
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .attack_paths import build_attack_paths
from .github_source import (
    download_github_repository,
    parse_github_repository_url,
    remove_untrusted_scanner_configuration,
)
from .report_html import render_html
from .scanner import scan

STATIC_DIR = Path(__file__).with_name("web_static")
_MAX_BODY = 64 * 1024
_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()
_SCAN_LOCK = threading.Lock()


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _safe_target(raw: object) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Choose a repository folder path.")
    if len(raw) > 4096 or "\x00" in raw:
        raise ValueError("The repository path is invalid.")
    target = Path(raw.strip()).expanduser()
    if target.drive.startswith("\\\\"):
        raise ValueError("Network share paths are not supported by the local dashboard.")
    if not target.is_absolute():
        raise ValueError("Enter an absolute folder path.")
    resolved = target.resolve(strict=True)
    if resolved.drive.startswith("\\\\"):
        raise ValueError("Network share paths are not supported by the local dashboard.")
    if not resolved.is_dir():
        raise ValueError("The selected path is not a directory.")
    return resolved


def _run_job(
    job_id: str, target: Path | None, profile: str, local_only: bool,
    github_url: str | None = None, github_token: str | None = None,
) -> None:
    def report_progress(stage: str) -> None:
        with _JOBS_LOCK:
            if job_id in _JOBS:
                _JOBS[job_id]["stage"] = stage

    try:
        with _SCAN_LOCK:
            with _JOBS_LOCK:
                _JOBS[job_id]["status"] = "downloading" if github_url else "running"
                _JOBS[job_id]["started_at"] = datetime.now(timezone.utc).isoformat()
            if github_url:
                with tempfile.TemporaryDirectory(prefix="reposentinel-github-scan-") as temp_dir:
                    target = Path(temp_dir) / "repository"
                    target.mkdir()
                    metadata = download_github_repository(github_url, target, github_token)
                    metadata["ignored_scanner_configs"] = remove_untrusted_scanner_configuration(target)
                    with _JOBS_LOCK:
                        _JOBS[job_id]["status"] = "running"
                        _JOBS[job_id]["downloaded_files"] = metadata["files_downloaded"]
                    result = scan(target, local_only=local_only, profile=profile, respect_repository_config=False, progress_callback=report_progress)
                    result.target = github_url
                    for finding in result.findings:
                        if finding.path:
                            try:
                                finding_path = Path(finding.path)
                                if not finding_path.is_absolute():
                                    finding_path = target / finding_path
                                finding.path = finding_path.resolve().relative_to(target.resolve()).as_posix()
                            except (OSError, ValueError):
                                finding.path = None
            else:
                result = scan(target, local_only=local_only, profile=profile, progress_callback=report_progress)
        summary = result.to_dict()
        attack_paths = build_attack_paths(result.findings)
        payload = {**summary, "attack_paths": attack_paths}
        with _JOBS_LOCK:
            _JOBS[job_id].update(
                status="completed",
                finished_at=datetime.now(timezone.utc).isoformat(),
                result=payload,
                findings=[item.to_dict() for item in result.findings],
                _result_object=result,
                _attack_paths=attack_paths,
            )
    except (OSError, ValueError, TypeError, RuntimeError, TimeoutError, subprocess.TimeoutExpired) as exc:
        with _JOBS_LOCK:
            _JOBS[job_id].update(
                status="failed",
                finished_at=datetime.now(timezone.utc).isoformat(),
                error=str(exc)[:500],
            )
    except Exception as exc:  # noqa: BLE001 - keep unexpected worker failures from leaving jobs stuck.
        with _JOBS_LOCK:
            _JOBS[job_id].update(
                status="failed",
                finished_at=datetime.now(timezone.utc).isoformat(),
                error=f"Unexpected scan error ({type(exc).__name__}). Check the local console for diagnostics.",
            )


def create_handler():
    class RepoSentinelHandler(BaseHTTPRequestHandler):
        server_version = "RepoSentinelWeb/0.1"

        def log_message(self, _format, *_args):
            return

        def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8",
                  extra_headers: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            self._send(status, _json_bytes(payload))

        def _local_request(self) -> bool:
            host = self.headers.get("Host", "").split(":", 1)[0].strip("[]").lower()
            if host not in {"127.0.0.1", "localhost", "::1"}:
                return False
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
                    return False
            return True

        def do_GET(self):
            if not self._local_request():
                self._json(403, {"error": "Local browser access only."})
                return
            parsed = urlparse(self.path)
            if parsed.path == "/api/health":
                self._json(200, {
                    "status": "ok",
                    "application": "RepoSentinel",
                    "engines": {
                        "gitleaks": bool(shutil.which("gitleaks")),
                        "git": bool(shutil.which("git")),
                        "semgrep": bool(shutil.which("semgrep")),
                        "pip_audit": bool(shutil.which("pip-audit")),
                        "npm": bool(shutil.which("npm")),
                        "osv_scanner": bool(shutil.which("osv-scanner")),
                        "trivy": bool(shutil.which("trivy")),
                    },
                })
                return
            if parsed.path.startswith("/api/scans/") and parsed.path.endswith("/report"):
                parts = parsed.path.strip("/").split("/")
                job_id = parts[2] if len(parts) == 4 else ""
                query = parse_qs(parsed.query)
                report_format = query.get("format", ["html"])[0]
                with _JOBS_LOCK:
                    job = _JOBS.get(job_id)
                    result = job.get("_result_object") if job else None
                    paths = job.get("_attack_paths") if job else None
                if result is None:
                    self._json(404, {"error": "Completed scan not found."})
                    return
                if report_format == "html":
                    body = render_html(result, attack_paths=paths).encode("utf-8")
                    self._send(200, body, "text/html; charset=utf-8",
                               {"Content-Disposition": 'attachment; filename="reposentinel-report.html"'})
                elif report_format == "json":
                    payload = {**result.to_dict(), "attack_paths": paths}
                    self._send(200, _json_bytes(payload), "application/json; charset=utf-8",
                               {"Content-Disposition": 'attachment; filename="reposentinel-report.json"'})
                else:
                    self._json(400, {"error": "Supported report formats are html and json."})
                return
            if parsed.path.startswith("/api/scans/"):
                job_id = parsed.path.rsplit("/", 1)[-1]
                with _JOBS_LOCK:
                    job = _JOBS.get(job_id)
                    if not job:
                        self._json(404, {"error": "Scan not found."})
                        return
                    public = {key: value for key, value in job.items()
                              if not key.startswith("_")}
                self._json(200, public)
                return
            if parsed.path == "/api/scans":
                with _JOBS_LOCK:
                    jobs = []
                    for job in sorted(_JOBS.values(), key=lambda item: item["created_at"], reverse=True)[:20]:
                        item = {key: value for key, value in job.items()
                                if not key.startswith("_") and key not in {"result", "findings"}}
                        if job.get("result"):
                            result = job["result"]
                            item["summary"] = {
                                "finding_count": result.get("finding_count", 0),
                                "observed_risk_index": result.get("observed_risk_index", 0),
                                "observed_risk_rating": result.get("observed_risk_rating", "unknown"),
                            }
                        jobs.append(item)
                self._json(200, {"scans": jobs})
                return
            if parsed.path == "/":
                asset = STATIC_DIR / "index.html"
            elif parsed.path in {"/app.css", "/app.js"}:
                asset = STATIC_DIR / parsed.path.lstrip("/")
            else:
                self._json(404, {"error": "Not found."})
                return
            try:
                body = asset.read_bytes()
            except OSError:
                self._json(500, {"error": "The web interface assets are missing."})
                return
            content_type = mimetypes.guess_type(asset.name)[0] or "application/octet-stream"
            if content_type.startswith("text/") or content_type in {"application/javascript"}:
                content_type += "; charset=utf-8"
            self._send(200, body, content_type)

        def do_POST(self):
            if not self._local_request():
                self._json(403, {"error": "Local browser access only."})
                return
            request_path = urlparse(self.path).path
            if request_path == "/api/select-folder":
                try:
                    import tkinter
                    from tkinter import filedialog

                    root = tkinter.Tk()
                    root.withdraw()
                    root.attributes("-topmost", True)
                    selected = filedialog.askdirectory(title="Select a repository folder")
                    root.destroy()
                    self._json(200, {"path": selected or None, "cancelled": not bool(selected)})
                except Exception:  # noqa: BLE001 - platform Tk errors vary by desktop environment.
                    self._json(501, {"error": "The native folder picker is unavailable. Enter the folder path manually."})
                return
            if request_path != "/api/scans":
                self._json(404, {"error": "Not found."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 1 or length > _MAX_BODY:
                    raise ValueError("Request size is invalid.")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict):
                    raise TypeError("Invalid scan request.")
                github_url = payload.get("github_url")
                github_token = payload.get("github_token") or None
                if github_url:
                    if payload.get("path"):
                        raise ValueError("Choose either a local folder or a GitHub URL, not both.")
                    parse_github_repository_url(github_url)
                    target = None
                    if github_token is not None and (not isinstance(github_token, str) or len(github_token) > 512):
                        raise ValueError("The GitHub token is invalid.")
                else:
                    if github_token:
                        raise ValueError("A GitHub token can only be used with a GitHub repository URL.")
                    target = _safe_target(payload.get("path"))
                profile = payload.get("profile", "balanced")
                if profile not in {"balanced", "strict"}:
                    raise ValueError("Choose the balanced or strict policy profile.")
                local_only = payload.get("local_only", True)
                if not isinstance(local_only, bool):
                    raise TypeError("The local-only option must be true or false.")
            except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
                self._json(400, {"error": str(exc)[:300]})
                return

            job_id = uuid.uuid4().hex
            job = {
                "id": job_id,
                "status": "queued",
                "target": github_url or str(target),
                "source_type": "github" if github_url else "local",
                "profile": profile,
                "local_only": local_only,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            with _JOBS_LOCK:
                finished = sorted(
                    (key for key, value in _JOBS.items()
                     if value["status"] in {"completed", "failed"}),
                    key=lambda key: _JOBS[key]["created_at"],
                )
                while len(_JOBS) >= 20 and finished:
                    _JOBS.pop(finished.pop(0), None)
                if len(_JOBS) >= 20:
                    self._json(429, {"error": "The local scan queue is full. Wait for an existing scan to finish."})
                    return
                _JOBS[job_id] = job
            threading.Thread(
                target=_run_job, args=(job_id, target, profile, local_only, github_url, github_token), daemon=True
            ).start()
            self._json(202, {key: value for key, value in job.items()})

        def do_OPTIONS(self):
            self._json(405, {"error": "Method not allowed."})

    return RepoSentinelHandler


def main() -> int:
    """Start the local dashboard; it is intentionally bound to loopback only."""
    server = ThreadingHTTPServer(("127.0.0.1", 8765), create_handler())
    print("RepoSentinel web dashboard: http://127.0.0.1:8765")
    print("Local machine access only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

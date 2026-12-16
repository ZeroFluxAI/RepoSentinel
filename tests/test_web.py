import pytest

from reposentinel import web


def test_safe_target_accepts_existing_absolute_directory(tmp_path):
    assert web._safe_target(str(tmp_path)) == tmp_path.resolve()


@pytest.mark.parametrize("value", ["", "   ", None, 42, "relative/project"])
def test_safe_target_rejects_missing_or_relative_paths(value):
    with pytest.raises(ValueError):
        web._safe_target(value)


def test_safe_target_rejects_file_path(tmp_path):
    target = tmp_path / "README.md"
    target.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        web._safe_target(str(target))


def test_safe_target_rejects_nonexistent_path(tmp_path):
    with pytest.raises(FileNotFoundError):
        web._safe_target(str(tmp_path / "missing"))


def test_web_assets_are_present_and_local():
    assert (web.STATIC_DIR / "index.html").is_file()
    assert (web.STATIC_DIR / "app.css").is_file()
    assert (web.STATIC_DIR / "app.js").is_file()
    html = (web.STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert 'src="/app.js"' in html
    assert 'href="/app.css"' in html
    assert "https://" not in html


def test_local_http_server_serves_health_and_blocks_foreign_host():
    import json
    import threading
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.create_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(base + "/api/health", timeout=3) as response:
            assert response.status == 200
            assert json.loads(response.read())["status"] == "ok"
        request = Request(base + "/api/health", headers={"Host": "attacker.example"})
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_scan_api_rejects_relative_path_without_starting_job():
    import json
    import threading
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.create_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    request = Request(
        base + "/api/scans",
        data=json.dumps({"path": "relative/path"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 400
        assert "absolute" in json.loads(error.value.read())["error"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)



def test_github_scan_request_queues_without_storing_token(monkeypatch):
    import json
    import threading
    from urllib.request import Request, urlopen

    server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.create_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(web.threading.Thread, "start", lambda self: None)
    request = Request(
        base + "/api/scans",
        data=json.dumps({
            "github_url": "https://github.com/acme/service/tree/main",
            "github_token": "temporary-test-token",
            "profile": "balanced",
            "local_only": True,
        }).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            assert response.status == 202
            job = json.loads(response.read())
        assert job["source_type"] == "github"
        assert job["target"] == "https://github.com/acme/service/tree/main"
        assert "github_token" not in job
        assert "temporary-test-token" not in json.dumps(job)
        web._JOBS.pop(job["id"], None)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

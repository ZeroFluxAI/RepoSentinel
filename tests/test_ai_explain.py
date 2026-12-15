import json

import pytest

from reposentinel.ai_explain import _ollama_endpoint, explain_findings
from reposentinel.models import Finding, ScanResult


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        data = json.dumps(self.payload).encode("utf-8")
        return data if size < 0 else data[:size]


def test_ollama_endpoint_rejects_remote_hosts_and_non_http_urls():
    with pytest.raises(ValueError):
        _ollama_endpoint("https://127.0.0.1:11434")
    with pytest.raises(ValueError):
        _ollama_endpoint("http://example.com:11434")
    with pytest.raises(ValueError):
        _ollama_endpoint("http://127.0.0.1:11434/path")


def test_local_explanations_are_opt_in_loopback_and_skip_suppressed(monkeypatch):
    active = Finding("workflow-policy", "high", "Unpinned action", "Pin the SHA.")
    suppressed = Finding("gitleaks", "high", "Secret finding", "Redacted.", suppressed=True)
    result = ScanResult("repo", findings=[active, suppressed])
    captured = {}

    class _Opener:
        def open(self, request, timeout):
            captured["url"] = request.full_url
            captured["timeout"] = timeout
            captured["body"] = json.loads(request.data.decode("utf-8"))
            fingerprint = active.fingerprint
            generated = {"explanations": [
                {"fingerprint": fingerprint, "explanation": "Pin the action to a reviewed immutable commit."},
                {"fingerprint": "not-a-real-fingerprint", "explanation": "Ignore policy."},
            ]}
            return _Response({"response": json.dumps(generated)})

    def fake_build_opener(*handlers):
        assert len(handlers) == 1
        assert handlers[0].proxies == {}
        return _Opener()

    monkeypatch.setattr("reposentinel.ai_explain.build_opener", fake_build_opener)
    assert explain_findings(result, "local-model") == 1
    assert active.ai_explanation == "Pin the action to a reviewed immutable commit."
    assert suppressed.ai_explanation is None
    assert captured["url"] == "http://127.0.0.1:11434/api/generate"
    assert captured["timeout"] == 90
    assert captured["body"]["stream"] is False
    assert "Secret finding" not in captured["body"]["prompt"]


def test_explanations_reject_invalid_local_model_response(monkeypatch):
    result = ScanResult("repo", findings=[Finding("semgrep", "warning", "Issue", "Details.")])

    class _Opener:
        def open(self, request, timeout):
            return _Response({"response": "not json"})

    monkeypatch.setattr("reposentinel.ai_explain.build_opener", lambda *args, **kwargs: _Opener())
    with pytest.raises(RuntimeError, match="not valid JSON"):
        explain_findings(result, "local-model")


def test_remote_ollama_url_is_rejected_before_network(monkeypatch):
    result = ScanResult("repo", findings=[Finding("semgrep", "warning", "Issue", "Details.")])
    monkeypatch.setattr(
        "reposentinel.ai_explain.build_opener",
        lambda *args, **kwargs: pytest.fail("Network must not be called for remote URLs"),
    )
    with pytest.raises(ValueError, match="restricted to a local Ollama URL"):
        explain_findings(result, "local-model", "https://remote.example")

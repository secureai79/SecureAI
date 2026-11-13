"""Tests for the minimal Groq client. httpx.post is replaced; there is no network access."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import httpx
import pytest

from app.scanner import groq_client


class Resp:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else json.dumps(body or {})

    def json(self):
        return self._body


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_testkey")
    monkeypatch.delenv("GROQ_BASE_URL", raising=False)
    monkeypatch.setattr(groq_client.time, "sleep", lambda s: None)


def test_sends_bearer_key_to_groq_and_returns_json(monkeypatch):
    seen = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        seen.update(url=url, headers=headers, json=json)
        return Resp(200, {"choices": [{"message": {"content": "hi"}}]})

    monkeypatch.setattr(groq_client.httpx, "post", fake_post)
    out = groq_client.chat({"model": "m", "messages": []})
    assert seen["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer gsk_testkey"
    assert groq_client.message_text(out) == "hi"


def test_missing_key_raises(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    with pytest.raises(groq_client.GroqError):
        groq_client.chat({})


def test_retries_once_on_rate_limit_then_succeeds(monkeypatch):
    replies = [Resp(429, text="slow down"), Resp(200, {"choices": []})]
    monkeypatch.setattr(groq_client.httpx, "post", lambda *a, **k: replies.pop(0))
    assert groq_client.chat({}) == {"choices": []}
    assert replies == []


def test_retries_once_on_malformed_tool_call(monkeypatch):
    replies = [Resp(400, text='{"error":{"code":"tool_use_failed"}}'), Resp(200, {"ok": 1})]
    monkeypatch.setattr(groq_client.httpx, "post", lambda *a, **k: replies.pop(0))
    assert groq_client.chat({}) == {"ok": 1}


def test_other_client_errors_are_not_retried_and_leak_no_body(monkeypatch):
    calls = []

    def fake_post(*a, **k):
        calls.append(1)
        return Resp(401, text="invalid key; prompt was: SECRET-PROMPT-TEXT")

    monkeypatch.setattr(groq_client.httpx, "post", fake_post)
    with pytest.raises(groq_client.GroqError) as exc:
        groq_client.chat({})
    assert len(calls) == 1
    assert "SECRET-PROMPT-TEXT" not in str(exc.value) and "401" in str(exc.value)


def test_network_errors_become_groq_errors(monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("dns failure for api.groq.com with payload ...")

    monkeypatch.setattr(groq_client.httpx, "post", boom)
    with pytest.raises(groq_client.GroqError) as exc:
        groq_client.chat({})
    assert "payload" not in str(exc.value)


def test_plain_http_base_url_is_ignored(monkeypatch):
    monkeypatch.setenv("GROQ_BASE_URL", "http://evil.example/v1")
    seen = {}
    monkeypatch.setattr(groq_client.httpx, "post",
                        lambda url, **k: seen.setdefault("url", url) and Resp(200, {}))
    groq_client.chat({})
    assert seen["url"].startswith("https://api.groq.com/")


def test_tool_arguments_parsing():
    def resp(args, name="submit_fix"):
        return {"choices": [{"message": {"tool_calls": [{"function": {"name": name, "arguments": args}}]}}]}

    assert groq_client.tool_arguments(resp('{"a": 1}'), "submit_fix") == {"a": 1}
    assert groq_client.tool_arguments(resp({"a": 2}), "submit_fix") == {"a": 2}
    assert groq_client.tool_arguments(resp("not json"), "submit_fix") is None
    assert groq_client.tool_arguments(resp("[1, 2]"), "submit_fix") is None
    assert groq_client.tool_arguments(resp('{"a": 1}', name="other"), "submit_fix") is None
    assert groq_client.tool_arguments({"choices": []}, "submit_fix") is None
    assert groq_client.message_text({}) == ""

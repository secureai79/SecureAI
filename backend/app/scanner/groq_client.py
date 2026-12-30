"""Minimal Groq chat-completions client (OpenAI-compatible API) built on httpx.

httpx is already a hard dependency, so no extra package is needed. Used by the optional LLM
triage stage (llm_analyzer.py) and by the AI assistance features (ai_assist.py).

Errors deliberately carry no response body: provider messages can echo prompt content, and
prompts may include customer code or metadata.
"""
from __future__ import annotations

import json
from typing import Optional
import os
import time
from typing import Any

import httpx

DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"


class GroqError(Exception):
    """The Groq request failed. The message is safe to log and never contains prompt content."""


def api_key() -> Optional[str]:
    return os.environ.get("GROQ_API_KEY") or None


def _base_url() -> str:
    url = (os.environ.get("GROQ_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
    # Prompts can contain customer data: never send them over plain HTTP.
    return url if url.startswith("https://") else DEFAULT_BASE_URL


def chat(payload: dict, timeout: float = 60.0) -> dict:
    """POST /chat/completions and return the parsed JSON response.

    Retries once on a transient failure (429/5xx, network error) or when the model produced a
    malformed tool call, which Groq reports as a 400 with code "tool_use_failed".
    """
    key = api_key()
    if not key:
        raise GroqError("GROQ_API_KEY is not set")
    url = f"{_base_url()}/chat/completions"
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}

    last = "request failed"
    for attempt in range(2):
        try:
            resp = httpx.post(url, json=payload, headers=headers, timeout=timeout)
        except httpx.HTTPError:
            last = "network error"
            if attempt == 0:
                time.sleep(0.5)
                continue
            break
        if resp.status_code == 200:
            try:
                return resp.json()
            except ValueError as exc:
                raise GroqError("invalid JSON from provider") from exc
        last = f"HTTP {resp.status_code}"
        retryable = resp.status_code in (429, 500, 502, 503, 504) or (
            resp.status_code == 400 and "tool_use_failed" in resp.text
        )
        if retryable and attempt == 0:
            time.sleep(1.0)
            continue
        break
    raise GroqError(last)


def message_text(resp: dict) -> str:
    """Assistant text of the first choice ('' if absent)."""
    try:
        return str(resp["choices"][0]["message"].get("content") or "")
    except (KeyError, IndexError, TypeError, AttributeError):
        return ""


def tool_arguments(resp: dict, name: str) -> Optional[dict]:
    """Arguments of the first call to tool ``name`` (None if the model did not call it properly)."""
    try:
        calls: list[Any] = resp["choices"][0]["message"].get("tool_calls") or []
    except (KeyError, IndexError, TypeError, AttributeError):
        return None
    for call in calls:
        fn = call.get("function") if isinstance(call, dict) else None
        if isinstance(fn, dict) and fn.get("name") == name:
            args = fn.get("arguments")
            if isinstance(args, dict):
                return args
            try:
                data = json.loads(args or "")
            except (TypeError, ValueError):
                return None
            return data if isinstance(data, dict) else None
    return None

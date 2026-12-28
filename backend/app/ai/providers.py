"""Provider adapters for vLLM, Ollama and generic OpenAI-compatible endpoints (spec §11.1).

The adapters do not assume shared URL paths, authentication or response
formats: the OpenAI-style adapter serves vLLM and generic endpoints (base URL
normally ends in `/v1`); Ollama uses its native API (`/api/chat`) or, if the
administrator selects it, its OpenAI-compatible endpoint.

Hidden reasoning (``reasoning_content``, ``reasoning``, Ollama ``thinking``,
``<think>…</think>`` blocks) is stripped from every response and never
returned, stored or logged (spec §11.1.1 item 9).
"""

from __future__ import annotations

import json
import re
import ssl
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.redaction import MASK, redact_url_credentials

from .config import ThinkingConfig, UnsupportedThinkingMode

_THINK_BLOCK = re.compile(r"<think>.*?</think>\s*", re.S | re.I)
_BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=\-]+")


@dataclass
class ProviderSettings:
    name: str
    provider_type: str
    api_style: str  # "openai" | "ollama_native"
    base_url: str
    model: str
    api_key: str | None = None
    timeout_seconds: float = 120.0
    max_tokens: int = 4096
    temperature: float | None = 0.1
    top_p: float | None = None
    tls_verify: bool = True
    ca_cert_pem: str | None = None
    structured_output: str = "none"
    thinking: ThinkingConfig = field(default_factory=ThinkingConfig)


@dataclass
class ChatResult:
    content: str
    model: str | None
    finish_reason: str | None
    usage: dict[str, Any]
    reasoning_present: bool
    thinking: dict[str, Any]
    http_status: int
    latency_ms: int


class LLMError(Exception):
    def __init__(self, code: str, message: str, http_status: int | None = None):
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


def redact(text: str, settings: ProviderSettings | None = None) -> str:
    out = redact_url_credentials(text)
    out = _BEARER.sub(lambda m: m.group(1) + MASK, out)
    if settings and settings.api_key:
        out = out.replace(settings.api_key, MASK)
    return out[:500]


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + path


def _client(settings: ProviderSettings, transport: httpx.BaseTransport | None) -> httpx.Client:
    verify: bool | ssl.SSLContext = settings.tls_verify
    if settings.tls_verify and settings.ca_cert_pem:
        verify = ssl.create_default_context(cadata=settings.ca_cert_pem)
    headers = {"Accept": "application/json"}
    if settings.api_key:
        headers["Authorization"] = f"Bearer {settings.api_key}"
    return httpx.Client(transport=transport, verify=verify, timeout=settings.timeout_seconds, headers=headers,
                        follow_redirects=False)


def _send(settings: ProviderSettings, method: str, url: str, transport: httpx.BaseTransport | None,
          body: dict[str, Any] | None = None) -> tuple[int, Any, int]:
    start = time.monotonic()
    try:
        with _client(settings, transport) as c:
            resp = c.request(method, url, json=body)
    except httpx.TimeoutException as exc:
        raise LLMError("timeout", f"request timed out after {settings.timeout_seconds}s") from exc
    except httpx.ConnectError as exc:
        msg = redact(str(exc), settings)
        code = "tls_error" if any(s in msg.upper() for s in ("SSL", "CERTIFICATE", "TLS")) else "connection_failed"
        raise LLMError(code, msg) from exc
    except httpx.HTTPError as exc:
        raise LLMError("connection_failed", redact(str(exc), settings)) from exc
    latency = int((time.monotonic() - start) * 1000)
    if resp.status_code in (401, 403):
        raise LLMError("auth_failed", f"endpoint rejected the credentials (HTTP {resp.status_code})", resp.status_code)
    if resp.status_code == 404:
        raise LLMError("not_found", "endpoint path or model not found (HTTP 404) — check the base URL and API style",
                       404)
    if resp.status_code in (400, 422):
        raise LLMError("request_rejected", "endpoint rejected the request: " + redact(resp.text, settings),
                       resp.status_code)
    if resp.status_code >= 300:
        raise LLMError("server_error", f"HTTP {resp.status_code}: " + redact(resp.text, settings), resp.status_code)
    try:
        return resp.status_code, resp.json(), latency
    except ValueError as exc:
        raise LLMError("invalid_response", "endpoint returned non-JSON content", resp.status_code) from exc


# ---------------------------------------------------------------- thinking
def apply_thinking(body: dict[str, Any], settings: ProviderSettings, mode: str) -> dict[str, Any]:
    """Apply the configured mapping for `mode`. Returns what was *requested* (never what the model did)."""
    if mode == "auto":
        return {"mode": "auto", "request": "not_requested", "parameter": None, "warning": None}
    param = getattr(settings.thinking, mode, None)
    if param is None:
        if settings.thinking.fallback == "fail":
            raise UnsupportedThinkingMode(
                f"thinking mode '{mode}' is not configured for provider '{settings.name}' (model {settings.model}); "
                "configure a provider/model-specific parameter or use Auto")
        return {"mode": mode, "request": "unsupported_fallback", "parameter": None,
                "warning": f"thinking mode '{mode}' is not configured for this model; the request was sent without a "
                           "thinking override, so the provider default applies"}
    if param.location == "chat_template_kwargs":
        if settings.api_style != "openai":
            raise UnsupportedThinkingMode("chat_template_kwargs is only valid for the OpenAI-compatible API style")
        body.setdefault("chat_template_kwargs", {})[param.param] = param.value
    elif param.location == "options":
        if settings.api_style != "ollama_native":
            raise UnsupportedThinkingMode("`options` is only valid for the Ollama native API style")
        body.setdefault("options", {})[param.param] = param.value
    else:
        body[param.param] = param.value
    return {"mode": mode, "request": "requested", "parameter": f"{param.location}.{param.param}", "warning": None}


# -------------------------------------------------------------------- chat
def build_chat(settings: ProviderSettings, messages: list[dict[str, str]], mode: str, *,
               max_tokens: int | None = None, json_schema: dict[str, Any] | None = None
               ) -> tuple[str, dict[str, Any], dict[str, Any]]:
    limit = min(max_tokens or settings.max_tokens, settings.max_tokens)
    if settings.api_style == "openai":
        url = _join(settings.base_url, "/chat/completions")
        body: dict[str, Any] = {"model": settings.model, "messages": messages, "max_tokens": limit, "stream": False}
        if settings.temperature is not None:
            body["temperature"] = settings.temperature
        if settings.top_p is not None:
            body["top_p"] = settings.top_p
        if json_schema is not None and settings.structured_output == "json_object":
            body["response_format"] = {"type": "json_object"}
        elif json_schema is not None and settings.structured_output == "json_schema":
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": "result", "schema": json_schema, "strict": True}}
    else:
        url = _join(settings.base_url, "/api/chat")
        options: dict[str, Any] = {"num_predict": limit}
        if settings.temperature is not None:
            options["temperature"] = settings.temperature
        if settings.top_p is not None:
            options["top_p"] = settings.top_p
        body = {"model": settings.model, "messages": messages, "stream": False, "options": options}
        if json_schema is not None and settings.structured_output == "json_object":
            body["format"] = "json"
        elif json_schema is not None and settings.structured_output == "json_schema":
            body["format"] = json_schema
    thinking = apply_thinking(body, settings, mode)
    return url, body, thinking


def strip_reasoning(content: str) -> tuple[str, bool]:
    stripped = _THINK_BLOCK.sub("", content)
    found = stripped != content
    low = stripped.lstrip().lower()
    if low.startswith("<think>"):  # unterminated reasoning block: nothing user-facing
        return "", True
    return stripped.strip(), found


def parse_chat(settings: ProviderSettings, data: Any) -> tuple[str, str | None, str | None, dict[str, Any], bool]:
    try:
        if settings.api_style == "openai":
            choice = data["choices"][0]
            msg = choice.get("message") or {}
            reasoning = bool(msg.get("reasoning_content") or msg.get("reasoning"))
            content, think = strip_reasoning(str(msg.get("content") or ""))
            return content, data.get("model"), choice.get("finish_reason"), dict(data.get("usage") or {}), reasoning or think
        msg = data["message"]
        reasoning = bool(msg.get("thinking"))
        content, think = strip_reasoning(str(msg.get("content") or ""))
        usage = {k: data[k] for k in ("prompt_eval_count", "eval_count") if k in data}
        return content, data.get("model"), data.get("done_reason"), usage, reasoning or think
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMError("invalid_response", "unexpected response format for the configured API style") from exc


def chat(settings: ProviderSettings, messages: list[dict[str, str]], mode: str, *,
         transport: httpx.BaseTransport | None = None, max_tokens: int | None = None,
         json_schema: dict[str, Any] | None = None) -> ChatResult:
    url, body, thinking = build_chat(settings, messages, mode, max_tokens=max_tokens, json_schema=json_schema)
    status, data, latency = _send(settings, "POST", url, transport, body)
    content, model, finish, usage, reasoning = parse_chat(settings, data)
    return ChatResult(content, model, finish, usage, reasoning, thinking, status, latency)


def list_models(settings: ProviderSettings, transport: httpx.BaseTransport | None = None) -> list[str]:
    if settings.api_style == "openai":
        _, data, _ = _send(settings, "GET", _join(settings.base_url, "/models"), transport)
        return sorted(str(m.get("id")) for m in (data.get("data") or []) if isinstance(m, dict))
    _, data, _ = _send(settings, "GET", _join(settings.base_url, "/api/tags"), transport)
    return sorted(str(m.get("name") or m.get("model")) for m in (data.get("models") or []) if isinstance(m, dict))


# -------------------------------------------------------------------- tests
def check_connection(settings: ProviderSettings, transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    """List models (where supported) and send a minimal chat request with Auto thinking mode."""
    steps: list[dict[str, Any]] = []
    model_listed: bool | None = None
    try:
        models = list_models(settings, transport)
        model_listed = settings.model in models
        steps.append({"step": "list_models", "ok": True, "models": models[:50],
                      "message": None if model_listed else f"model '{settings.model}' not in the listed models"})
    except LLMError as exc:
        steps.append({"step": "list_models", "ok": False, "code": exc.code, "message": exc.message})
        if exc.code in ("connection_failed", "tls_error", "auth_failed", "timeout"):
            return {"status": "failed", "code": exc.code, "message": exc.message, "steps": steps,
                    "model_listed": None}
    try:
        r = chat(settings, [{"role": "user", "content": "Reply with the single word OK."}], "auto",
                 transport=transport, max_tokens=16)
        steps.append({"step": "chat", "ok": True, "http_status": r.http_status, "latency_ms": r.latency_ms,
                      "model": r.model, "message": None})
    except LLMError as exc:
        steps.append({"step": "chat", "ok": False, "code": exc.code, "message": exc.message})
        return {"status": "failed", "code": exc.code, "message": exc.message, "steps": steps,
                "model_listed": model_listed}
    return {"status": "ok", "message": "endpoint reachable and chat request accepted", "steps": steps,
            "model_listed": model_listed}


def check_thinking_mode(settings: ProviderSettings, mode: str,
                       transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    note = ("Acceptance of the request only shows the endpoint accepted the configured parameter. "
            "It does not prove the model enabled or suppressed its internal reasoning.")
    base = {"mode": mode, "note": note}
    try:
        r = chat(settings, [{"role": "user", "content": "Reply with the single word OK."}], mode,
                 transport=transport, max_tokens=64)
    except UnsupportedThinkingMode as exc:
        return {**base, "request_accepted": False, "code": "unsupported_mode", "message": str(exc),
                "thinking_request": "unsupported", "parameter": None}
    except LLMError as exc:
        return {**base, "request_accepted": False, "code": exc.code, "message": exc.message,
                "http_status": exc.http_status, "thinking_request": "requested" if mode != "auto" else "not_requested",
                "parameter": None}
    return {**base, "request_accepted": True, "http_status": r.http_status, "thinking_request": r.thinking["request"],
            "parameter": r.thinking["parameter"], "warning": r.thinking["warning"],
            "reasoning_fields_in_response": r.reasoning_present,
            "message": "request accepted" + (f" ({r.thinking['warning']})" if r.thinking["warning"] else "")}


def parse_json_content(content: str) -> Any:
    """Extract a JSON object from model output (tolerates surrounding prose / code fences)."""
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start:end + 1])
        raise

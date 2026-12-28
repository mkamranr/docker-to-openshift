"""LLM provider adapters, thinking-mode control and AI assistance (spec §11, §24.6).

All endpoints here are simulated with httpx.MockTransport (TEST MOCKS). No
real vLLM/Ollama endpoint has been exercised.
"""

from __future__ import annotations

import json
from typing import Any, Callable

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import text

from app.ai.config import ThinkingConfig, ThinkingParam, UnsupportedThinkingMode
from app.ai.providers import (
    LLMError,
    ProviderSettings,
    build_chat,
    chat,
    check_connection,
    check_thinking_mode,
    strip_reasoning,
)
from app.database.session import get_engine

from .test_api import ADMIN_PW, DEMO_FILES, client, demo, login, make_user  # noqa: F401  (fixtures)

API_KEY = "sk-test-very-secret-key-1234567890"


class FakeLLM:
    """Simulated endpoint. `style` selects the response format; `reply` the assistant content."""

    def __init__(self, style: str = "openai", reply: str = "OK", models: list[str] | None = None):
        self.style, self.reply, self.models = style, reply, models or ["test-model"]
        self.requests: list[tuple[str, str, dict[str, Any] | None, dict[str, str]]] = []
        self.reject_params: set[str] = set()
        self.status: int | None = None
        self.raise_exc: Exception | None = None
        self.reasoning = "secret chain of thought"

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, request.url.path, body, dict(request.headers)))
        if self.raise_exc:
            raise self.raise_exc
        if self.status:
            return httpx.Response(self.status, json={"error": f"denied for key {API_KEY}"})
        if body and (self.reject_params & set(body) or self.reject_params & set(body.get("chat_template_kwargs") or {})):
            return httpx.Response(400, json={"error": "unsupported parameter"})
        path = request.url.path
        if path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": m} for m in self.models]})
        if path.endswith("/api/tags"):
            return httpx.Response(200, json={"models": [{"name": m} for m in self.models]})
        if path.endswith("/chat/completions"):
            return httpx.Response(200, json={"model": body["model"], "choices": [{"finish_reason": "stop", "message": {
                "role": "assistant", "content": self.reply, "reasoning_content": self.reasoning}}],
                "usage": {"total_tokens": 5}})
        if path.endswith("/api/chat"):
            return httpx.Response(200, json={"model": body["model"], "done_reason": "stop", "message": {
                "role": "assistant", "content": self.reply, "thinking": self.reasoning}, "eval_count": 3})
        return httpx.Response(404)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


def settings(**kw: Any) -> ProviderSettings:
    base = dict(name="p", provider_type="vllm", api_style="openai", base_url="http://llm.local:8000/v1",
                model="test-model", api_key=API_KEY)
    base.update(kw)
    return ProviderSettings(**base)


VLLM_THINKING = ThinkingConfig(
    enabled=ThinkingParam(location="chat_template_kwargs", param="enable_thinking", value=True),
    disabled=ThinkingParam(location="chat_template_kwargs", param="enable_thinking", value=False))


# ------------------------------------------------------------------ adapters
def test_vllm_request_formatting_and_reasoning_stripped():
    fake = FakeLLM()
    r = chat(settings(thinking=VLLM_THINKING), [{"role": "user", "content": "hi"}], "disabled", transport=fake.transport)
    method, path, body, headers = fake.requests[0]
    assert (method, path) == ("POST", "/v1/chat/completions")
    assert body["model"] == "test-model" and body["stream"] is False and body["max_tokens"] == 4096
    assert body["chat_template_kwargs"] == {"enable_thinking": False}
    assert headers["authorization"] == f"Bearer {API_KEY}"
    assert r.content == "OK" and r.reasoning_present
    assert r.thinking == {"mode": "disabled", "request": "requested",
                          "parameter": "chat_template_kwargs.enable_thinking", "warning": None}
    assert "chain of thought" not in json.dumps(r.__dict__)


def test_ollama_native_request_formatting():
    fake = FakeLLM(style="ollama")
    cfg = ThinkingConfig(enabled=ThinkingParam(location="body", param="think", value=True))
    s = settings(provider_type="ollama", api_style="ollama_native", base_url="http://ollama:11434", api_key=None,
                 thinking=cfg, temperature=0.2)
    r = chat(s, [{"role": "user", "content": "hi"}], "enabled", transport=fake.transport)
    _, path, body, headers = fake.requests[0]
    assert path == "/api/chat" and body["think"] is True and body["options"] == {"num_predict": 4096, "temperature": 0.2}
    assert "authorization" not in headers and "max_tokens" not in body
    assert r.content == "OK" and r.reasoning_present


def test_ollama_openai_compatible_style_and_generic_endpoint():
    fake = FakeLLM()
    chat(settings(provider_type="ollama", base_url="http://ollama:11434/v1"), [{"role": "user", "content": "x"}],
         "auto", transport=fake.transport)
    chat(settings(provider_type="openai_compatible", base_url="https://gw.local/llm/v1", structured_output="json_object"),
         [{"role": "user", "content": "x"}], "auto", transport=fake.transport, json_schema={"type": "object"})
    assert fake.requests[0][1] == "/v1/chat/completions"
    assert fake.requests[1][1] == "/llm/v1/chat/completions"
    assert fake.requests[1][2]["response_format"] == {"type": "json_object"}


def test_auto_mode_omits_thinking_override():
    _, body, info = build_chat(settings(thinking=VLLM_THINKING), [], "auto")
    assert "chat_template_kwargs" not in body and info["request"] == "not_requested"


def test_unsupported_mode_fails_or_warns_explicitly():
    with pytest.raises(UnsupportedThinkingMode):
        build_chat(settings(), [], "enabled")  # no mapping, fallback=fail
    _, body, info = build_chat(settings(thinking=ThinkingConfig(fallback="omit_with_warning")), [], "enabled")
    assert info["request"] == "unsupported_fallback" and "provider default applies" in info["warning"]
    assert set(body) == {"model", "messages", "max_tokens", "stream", "temperature"}


def test_thinking_config_validation():
    with pytest.raises(ValidationError):
        ThinkingParam(location="body", param="model", value="x")  # reserved
    with pytest.raises(ValidationError):
        ThinkingParam(location="body", param="bad-name;rm", value=True)
    with pytest.raises(ValidationError):
        ThinkingParam(location="header", param="x", value=True)  # type: ignore[arg-type]
    with pytest.raises(UnsupportedThinkingMode):
        build_chat(settings(api_style="ollama_native", thinking=VLLM_THINKING), [], "enabled")


def test_strip_reasoning_blocks():
    assert strip_reasoning("<think>plan</think>\nAnswer") == ("Answer", True)
    assert strip_reasoning("<think>never closed") == ("", True)
    assert strip_reasoning("plain") == ("plain", False)


@pytest.mark.parametrize("exc,code", [
    (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), "tls_error"),
    (httpx.ConnectError("connection refused"), "connection_failed"),
    (httpx.ReadTimeout("timed out"), "timeout"),
])
def test_transport_failures_are_classified(exc, code):
    fake = FakeLLM()
    fake.raise_exc = exc
    with pytest.raises(LLMError) as e:
        chat(settings(), [], "auto", transport=fake.transport)
    assert e.value.code == code


def test_auth_failure_and_diagnostics_redacted():
    fake = FakeLLM()
    fake.status = 401
    result = check_connection(settings(), fake.transport)
    assert result["status"] == "failed" and result["code"] == "auth_failed"
    assert API_KEY not in json.dumps(result)
    fake.status = 500
    with pytest.raises(LLMError) as e:
        chat(settings(), [], "auto", transport=fake.transport)
    assert API_KEY not in e.value.message and "********" in e.value.message


def test_connection_test_reports_model_listing():
    fake = FakeLLM(models=["other-model"])
    result = check_connection(settings(), fake.transport)
    assert result["status"] == "ok" and result["model_listed"] is False
    assert "not in the listed models" in result["steps"][0]["message"]


def test_thinking_test_reports_rejection_and_never_claims_effect():
    fake = FakeLLM()
    fake.reject_params = {"enable_thinking"}
    s = settings(thinking=VLLM_THINKING)
    failed = check_thinking_mode(s, "enabled", fake.transport)
    assert failed["request_accepted"] is False and failed["code"] == "request_rejected"
    fake.reject_params = set()
    ok = check_thinking_mode(s, "enabled", fake.transport)
    assert ok["request_accepted"] is True and ok["thinking_request"] == "requested"
    assert "does not prove" in ok["note"]
    unsupported = check_thinking_mode(settings(), "disabled", fake.transport)
    assert unsupported["request_accepted"] is False and unsupported["code"] == "unsupported_mode"


# ------------------------------------------------------------------------ API
@pytest.fixture
def fake_llm(client):  # noqa: F811
    fake = FakeLLM()
    client.app.state.llm_transport = fake.transport
    return fake


def _create_provider(client, admin, **kw):  # noqa: F811
    body = {"name": "vllm-main", "provider_type": "vllm", "base_url": "http://vllm.internal:8000/v1/",
            "model": "test-model", "api_key": API_KEY, "structured_output": "json_object",
            "thinking_config": {"enabled": {"location": "chat_template_kwargs", "param": "enable_thinking", "value": True},
                                "disabled": {"location": "chat_template_kwargs", "param": "enable_thinking", "value": False}}}
    body.update(kw)
    return client.post("/api/v1/admin/llm/providers", headers=admin, json=body)


def test_provider_admin_api(client, demo, fake_llm):  # noqa: F811
    admin, eng = demo["admin"], demo["eng"]
    assert client.get("/api/v1/admin/llm/providers", headers=eng).status_code == 403
    r = _create_provider(client, admin)
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["base_url"] == "http://vllm.internal:8000/v1" and p["api_style"] == "openai"
    assert p["has_credential"] and p["is_default"] and "api_key" not in p
    assert p["thinking_support"] == {"enabled": "configured", "disabled": "configured"}
    assert API_KEY not in json.dumps(client.get("/api/v1/admin/llm/providers", headers=admin).json())

    bad = [
        {"base_url": "http://user:pw@host/v1"},
        {"base_url": "ftp://host"},
        {"thinking_config": {"enabled": {"location": "body", "param": "messages", "value": True}}},
        {"thinking_config": {"enabled": {"location": "options", "param": "think", "value": True}}},  # options needs ollama
        {"ca_cert_pem": "not a cert"},
        {"provider_type": "vllm", "api_style": "ollama_native"},
    ]
    for i, extra in enumerate(bad):
        resp = _create_provider(client, admin, name=f"bad{i}", **extra)
        assert resp.status_code == 422, (extra, resp.text)

    test = client.post(f"/api/v1/admin/llm/providers/{p['id']}/test", headers=admin).json()
    assert test["status"] == "ok" and test["model_listed"] is True
    th = client.post(f"/api/v1/admin/llm/providers/{p['id']}/test-thinking-mode", headers=admin,
                     json={"mode": "disabled"}).json()
    assert th["request_accepted"] and th["parameter"] == "chat_template_kwargs.enable_thinking"
    stored = client.get("/api/v1/admin/llm/providers", headers=admin).json()[0]
    assert stored["last_test"]["status"] == "ok" and stored["last_thinking_tests"]["disabled"]["request_accepted"]

    # Re-sending unchanged values or switching the selected mode keeps the results...
    same = client.patch(f"/api/v1/admin/llm/providers/{p['id']}", headers=admin,
                        json={"model": "test-model", "enabled": True, "thinking_mode": "disabled"}).json()
    assert same["last_test"]["status"] == "ok" and "disabled" in same["last_thinking_tests"]
    # ...changing the adapter configuration invalidates them.
    patched = client.patch(f"/api/v1/admin/llm/providers/{p['id']}", headers=admin, json={"model": "m2"}).json()
    assert patched["last_test"] is None and patched["last_thinking_tests"] == {}

    ollama = _create_provider(client, admin, name="ollama", provider_type="ollama", base_url="http://ollama:11434",
                              api_key=None, thinking_config={"enabled": {"location": "body", "param": "think",
                                                                         "value": True}}).json()
    assert ollama["api_style"] == "ollama_native" and not ollama["is_default"]

    defaults = client.patch("/api/v1/admin/llm/defaults", headers=admin,
                            json={"ai_enabled": True, "default_thinking_mode": "disabled",
                                  "default_provider_id": ollama["id"]}).json()
    assert defaults["ai_enabled"] and defaults["default_provider_id"] == ollama["id"]
    assert client.patch("/api/v1/admin/llm/defaults", headers=admin,
                        json={"task_enabled": {"bogus": True}}).status_code == 422

    # Credentials never stored in plaintext anywhere in the database.
    with get_engine().connect() as conn:
        for table in ("llm_providers", "llm_settings", "ai_interactions", "audit_logs"):
            for row in conn.execute(text(f"SELECT * FROM {table}")):
                assert API_KEY not in str(row)


def _finding_id(client, demo):  # noqa: F811
    inv = demo["inv"]["id"]
    client.post(f"/api/v1/compose-invocations/{inv}/analyze", headers=demo["eng"])
    res = client.get(f"/api/v1/projects/{demo['project']['id']}/compatibility-findings?rule_id=HC-001&service=api",
                     headers=demo["eng"]).json()
    return res["findings"][0]["id"]


def test_explain_finding(client, demo, fake_llm):  # noqa: F811
    admin, eng = demo["admin"], demo["eng"]
    fid = _finding_id(client, demo)
    r = client.post(f"/api/v1/compatibility-findings/{fid}/explain", headers=eng)
    assert r.status_code == 409 and r.json()["error"]["code"] == "ai_disabled"  # AI is optional and off by default

    p = _create_provider(client, admin).json()
    client.patch("/api/v1/admin/llm/defaults", headers=admin, json={"ai_enabled": True})
    fake_llm.reply = json.dumps({
        "explanation": "The api service has no health check, so OpenShift cannot tell when it is ready.",
        "risks": ["Traffic may reach the pod before it is ready", "$ oc set probe deploy/api --readiness"],
        "suggested_actions": ["Provide the HTTP health endpoint as evidence", "kubectl edit deploy api"],
        "confidence": "medium"})
    r = client.post(f"/api/v1/compatibility-findings/{fid}/explain", headers=eng)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ai_generated"] and "AI suggestion" in out["label"]
    assert out["suggestion"]["suggested_actions"] == ["Provide the HTTP health endpoint as evidence"]
    assert out["suggestion"]["risks"] == ["Traffic may reach the pod before it is ready"]
    assert any("command-like" in w for w in out["warnings"])
    assert out["thinking"] == {"mode": "auto", "request": "not_requested"}

    # The request sent to the model: system prompt + redacted finding/ADM context, no values.
    sent = fake_llm.requests[-1][2]
    payload = json.loads(sent["messages"][1]["content"])
    assert payload["finding"]["rule_id"] == "HC-001"
    names = {v["name"] for v in payload["service"]["environment_variables"]}
    assert {"API_SECRET_KEY", "DATABASE_URL"} <= names
    blob = json.dumps(sent)
    for secret in ("demo-fixture-not-a-real-secret", "demo-fixture-pass", "api-db.internal", API_KEY):
        assert secret not in blob
    assert sent["response_format"] == {"type": "json_object"}

    # The deterministic finding is unchanged.
    f = client.get(f"/api/v1/projects/{demo['project']['id']}/compatibility-findings?rule_id=HC-001&service=api",
                   headers=eng).json()["findings"][0]
    assert f["status"] == "open"

    # Invalid output is rejected, recorded, and not presented as a suggestion.
    fake_llm.reply = "Sure! Here is some prose without JSON."
    r = client.post(f"/api/v1/compatibility-findings/{fid}/explain", headers=eng)
    assert r.status_code == 502 and r.json()["error"]["code"] == "invalid_output"

    # Per-provider thinking mode applied to requests.
    client.patch(f"/api/v1/admin/llm/providers/{p['id']}", headers=admin, json={"thinking_mode": "disabled"})
    fake_llm.reply = json.dumps({"explanation": "x", "risks": [], "suggested_actions": [], "confidence": "low"})
    out = client.post(f"/api/v1/compatibility-findings/{fid}/explain", headers=eng).json()
    assert out["thinking"] == {"mode": "disabled", "request": "requested"}
    assert fake_llm.requests[-1][2]["chat_template_kwargs"] == {"enable_thinking": False}

    interactions = client.get("/api/v1/admin/llm/interactions", headers=admin).json()
    assert [i["status"] for i in interactions][:3] == ["ok", "invalid_output", "ok"]
    assert all(i["adapter_config_id"] and i["thinking_mode"] for i in interactions)
    dump = json.dumps(interactions)
    assert API_KEY not in dump and "chain of thought" not in dump
    assert client.get("/api/v1/ai/status", headers=eng).json()["tasks"]["compatibility_explanation"] is True

    # Endpoint failure: surfaced, not fatal.
    fake_llm.status = 503
    r = client.post(f"/api/v1/compatibility-findings/{fid}/explain", headers=eng)
    assert r.status_code == 502 and r.json()["error"]["code"] == "server_error"
    assert API_KEY not in r.text

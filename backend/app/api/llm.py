"""LLM provider administration and AI assistance (spec §11, §15.10, §17 "LLM administration")."""

from __future__ import annotations

import ssl
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.ai.config import ApiStyle, ProviderThinkingMode, ProviderType, StructuredOutput, ThinkingConfig, ThinkingMode
from app.ai.providers import check_connection, check_thinking_mode, redact
from app.ai.service import (
    TASKS,
    AIUnavailable,
    adapter_config_id,
    default_provider,
    explain_finding,
    interaction_out,
    provider_settings,
    settings_row,
    task_enabled,
)
from app.audit.log import record
from app.auth.rbac import Perm
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import ADMSnapshot, AIInteraction, LLMProvider, MigrationFinding, User
from app.services.stores import SecretStore

from .deps import APIError, get_crypto, load_project, require

router = APIRouter(tags=["llm"])


def get_llm_transport(request: Request) -> httpx.BaseTransport | None:
    """Test hook: app.state.llm_transport is None in production (real network)."""
    return getattr(request.app.state, "llm_transport", None)


def _check_url(v: str | None) -> str | None:
    if v is None:
        return v
    parts = urlsplit(v)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("base_url must be an http(s) URL")
    if parts.username or parts.password:
        raise ValueError("credentials must not be embedded in base_url; use api_key")
    if parts.query or parts.fragment:
        raise ValueError("base_url must not contain a query or fragment")
    return v.rstrip("/")


def _check_ca(v: str | None) -> str | None:
    if v:
        try:
            ssl.create_default_context(cadata=v)
        except (ssl.SSLError, ValueError) as exc:
            raise ValueError("ca_cert_pem is not a valid PEM certificate bundle") from exc
    return v or None


class ProviderBase(BaseModel):
    api_style: ApiStyle | None = None
    base_url: str | None = None
    model: str | None = Field(default=None, min_length=1, max_length=255)
    api_key: SecretStr | None = None
    clear_api_key: bool = False
    timeout_seconds: int | None = Field(default=None, ge=1, le=600)
    max_tokens: int | None = Field(default=None, ge=1, le=65536)
    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, gt=0, le=1)
    tls_verify: bool | None = None
    ca_cert_pem: str | None = Field(default=None, max_length=100_000)
    structured_output: StructuredOutput | None = None
    thinking_mode: ProviderThinkingMode | None = None
    thinking_config: ThinkingConfig | None = None
    enabled: bool | None = None
    is_default: bool | None = None

    _v_url = field_validator("base_url")(_check_url)
    _v_ca = field_validator("ca_cert_pem")(_check_ca)


class ProviderIn(ProviderBase):
    name: str = Field(min_length=1, max_length=200)
    provider_type: ProviderType
    base_url: str
    model: str = Field(min_length=1, max_length=255)


class ProviderPatch(ProviderBase):
    name: str | None = Field(default=None, min_length=1, max_length=200)


class ThinkingTestIn(BaseModel):
    mode: ThinkingMode


class DefaultsPatch(BaseModel):
    ai_enabled: bool | None = None
    default_thinking_mode: ThinkingMode | None = None
    default_provider_id: uuid.UUID | None = None
    task_enabled: dict[str, bool] | None = None

    @model_validator(mode="after")
    def _tasks(self) -> "DefaultsPatch":
        unknown = set(self.task_enabled or {}) - set(TASKS)
        if unknown:
            raise ValueError(f"unknown tasks: {sorted(unknown)}")
        return self


def _validate_thinking_location(style: str, cfg: dict[str, Any]) -> None:
    for mode in ("enabled", "disabled"):
        p = cfg.get(mode)
        if not p:
            continue
        if p["location"] == "chat_template_kwargs" and style != "openai":
            raise APIError(422, "invalid_thinking_config",
                           f"{mode}: chat_template_kwargs is only valid for the OpenAI-compatible API style")
        if p["location"] == "options" and style != "ollama_native":
            raise APIError(422, "invalid_thinking_config", f"{mode}: options is only valid for the Ollama native API")


def provider_out(p: LLMProvider) -> dict[str, Any]:
    cfg = p.thinking_config or {}
    support = {m: ("configured" if cfg.get(m) else f"not configured ({cfg.get('fallback', 'fail')})")
               for m in ("enabled", "disabled")}
    return {
        "id": str(p.id), "name": p.name, "provider_type": p.provider_type, "api_style": p.api_style,
        "base_url": p.base_url, "model": p.model, "has_credential": bool(p.credential_ref),
        "timeout_seconds": p.timeout_seconds, "max_tokens": p.max_tokens, "temperature": p.temperature,
        "top_p": p.top_p, "tls_verify": p.tls_verify, "has_ca_cert": bool(p.ca_cert_pem),
        "structured_output": p.structured_output, "thinking_mode": p.thinking_mode, "thinking_config": cfg,
        "thinking_support": support, "enabled": p.enabled, "is_default": p.is_default, "last_test": p.last_test,
        "last_thinking_tests": p.last_thinking_tests or {}, "adapter_config_id": adapter_config_id(p),
    }


def _load(db: Session, provider_id: uuid.UUID) -> LLMProvider:
    p = db.get(LLMProvider, provider_id)
    if p is None:
        raise APIError(404, "not_found", "LLM provider not found")
    return p


def _apply(db: Session, crypto: Crypto, p: LLMProvider, body: ProviderBase) -> list[str]:
    """Apply a create/patch body; returns the names of fields whose value actually changed."""
    data = body.model_dump(exclude_unset=True, exclude={"api_key", "clear_api_key", "thinking_config"})
    changed: list[str] = []
    if "api_style" in data:
        style = "openai" if p.provider_type in ("vllm", "openai_compatible") else data["api_style"]
        if style != p.api_style:
            p.api_style = style
            changed.append("api_style")
    for k, v in data.items():
        if k not in ("provider_type", "api_style") and getattr(p, k) != v:
            setattr(p, k, v)
            changed.append(k)
    if body.thinking_config is not None:
        cfg = body.thinking_config.model_dump(exclude_none=True)
        if cfg != (p.thinking_config or {}):
            p.thinking_config = cfg
            changed.append("thinking_config")
    _validate_thinking_location(p.api_style, p.thinking_config or {})
    if body.clear_api_key and p.credential_ref:
        p.credential_ref = None
        changed.append("api_key(cleared)")
    if body.api_key is not None:
        p.credential_ref = SecretStore(db, crypto, None).put(f"llm/{p.name}/api_key", body.api_key.get_secret_value())
        changed.append("api_key")
    if body.is_default:
        db.execute(update(LLMProvider).where(LLMProvider.id != p.id).values(is_default=False))
    return changed


@router.get("/admin/llm/providers")
def list_providers(db: Session = Depends(get_db), _: User = Depends(require(Perm.LLM_ADMIN))) -> list[dict]:
    return [provider_out(p) for p in db.scalars(select(LLMProvider).order_by(LLMProvider.name))]


@router.post("/admin/llm/providers", status_code=201)
def create_provider(body: ProviderIn, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                    user: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    if db.scalar(select(LLMProvider).where(LLMProvider.name == body.name)):
        raise APIError(409, "conflict", "a provider with this name exists")
    if body.provider_type != "ollama" and body.api_style == "ollama_native":
        raise APIError(422, "invalid_api_style", "ollama_native is only valid for Ollama providers")
    style = "openai" if body.provider_type in ("vllm", "openai_compatible") else (body.api_style or "ollama_native")
    p = LLMProvider(name=body.name, provider_type=body.provider_type, api_style=style, base_url=body.base_url,
                    model=body.model, timeout_seconds=body.timeout_seconds or 120, max_tokens=body.max_tokens or 4096,
                    temperature=body.temperature if body.temperature is not None else 0.1, top_p=body.top_p,
                    tls_verify=True if body.tls_verify is None else body.tls_verify,
                    structured_output=body.structured_output or "none", thinking_mode=body.thinking_mode or "inherit",
                    thinking_config={}, enabled=True if body.enabled is None else body.enabled, is_default=False)
    db.add(p)
    db.flush()
    changed = _apply(db, crypto, p, body)
    if not db.scalar(select(LLMProvider).where(LLMProvider.is_default.is_(True), LLMProvider.id != p.id)):
        p.is_default = True  # first provider becomes the default
    record(db, "llm.provider.create", user=user, target_type="llm_provider", target_id=p.id,
           details={"name": p.name, "provider_type": p.provider_type, "base_url": p.base_url, "model": p.model,
                    "fields": changed})
    db.commit()
    return provider_out(p)


# Changing these does not alter what is sent to the endpoint, so earlier test results remain valid.
_NON_ADAPTER_FIELDS = {"name", "enabled", "is_default", "thinking_mode"}


@router.patch("/admin/llm/providers/{provider_id}")
def patch_provider(provider_id: uuid.UUID, body: ProviderPatch, db: Session = Depends(get_db),
                   crypto: Crypto = Depends(get_crypto), user: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    p = _load(db, provider_id)
    if body.api_style == "ollama_native" and p.provider_type != "ollama":
        raise APIError(422, "invalid_api_style", "ollama_native is only valid for Ollama providers")
    changed = _apply(db, crypto, p, body)
    if set(changed) - _NON_ADAPTER_FIELDS:
        p.last_test = None  # adapter configuration changed: previous test results no longer apply
        p.last_thinking_tests = {}
    record(db, "llm.provider.update", user=user, target_type="llm_provider", target_id=p.id,
           details={"name": p.name, "fields": changed})
    db.commit()
    return provider_out(p)


def _settings_for(db: Session, crypto: Crypto, p: LLMProvider):
    key = SecretStore(db, crypto, None).get(p.credential_ref) if p.credential_ref else None
    return provider_settings(p, key)


@router.post("/admin/llm/providers/{provider_id}/test")
def test_provider(provider_id: uuid.UUID, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                  transport: httpx.BaseTransport | None = Depends(get_llm_transport),
                  user: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    p = _load(db, provider_id)
    settings = _settings_for(db, crypto, p)
    result = check_connection(settings, transport)
    result = _scrub(result, settings.api_key)
    p.last_test = result
    record(db, "llm.provider.test", user=user, target_type="llm_provider", target_id=p.id,
           result="success" if result["status"] == "ok" else "failure",
           details={"status": result["status"], "code": result.get("code")})
    db.commit()
    return result


@router.post("/admin/llm/providers/{provider_id}/test-thinking-mode")
def test_thinking(provider_id: uuid.UUID, body: ThinkingTestIn, db: Session = Depends(get_db),
                  crypto: Crypto = Depends(get_crypto),
                  transport: httpx.BaseTransport | None = Depends(get_llm_transport),
                  user: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    p = _load(db, provider_id)
    settings = _settings_for(db, crypto, p)
    result = _scrub(check_thinking_mode(settings, body.mode, transport), settings.api_key)
    p.last_thinking_tests = {**(p.last_thinking_tests or {}), body.mode: result}
    record(db, "llm.provider.test_thinking", user=user, target_type="llm_provider", target_id=p.id,
           result="success" if result["request_accepted"] else "failure",
           details={"mode": body.mode, "request_accepted": result["request_accepted"], "code": result.get("code")})
    db.commit()
    return result


def _scrub(obj: Any, secret: str | None) -> Any:
    if isinstance(obj, dict):
        return {k: _scrub(v, secret) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(v, secret) for v in obj]
    if isinstance(obj, str):
        out = redact(obj)
        return out.replace(secret, "********") if secret else out
    return obj


def _defaults_out(db: Session) -> dict[str, Any]:
    row = settings_row(db)
    p = default_provider(db)
    return {"ai_enabled": row.ai_enabled, "default_thinking_mode": row.default_thinking_mode,
            "default_provider_id": str(p.id) if p else None,
            "tasks": {t: {"label": label, "enabled": (row.task_enabled or {}).get(t, True)} for t, label in TASKS.items()}}


@router.get("/admin/llm/defaults")
def get_defaults(db: Session = Depends(get_db), _: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    out = _defaults_out(db)
    db.commit()
    return out


@router.patch("/admin/llm/defaults")
def patch_defaults(body: DefaultsPatch, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.LLM_ADMIN))) -> dict:
    row = settings_row(db)
    changes = body.model_dump(exclude_unset=True)
    if "ai_enabled" in changes:
        row.ai_enabled = body.ai_enabled
    if "default_thinking_mode" in changes:
        row.default_thinking_mode = body.default_thinking_mode
    if body.task_enabled is not None:
        row.task_enabled = {**(row.task_enabled or {}), **body.task_enabled}
    if body.default_provider_id is not None:
        p = _load(db, body.default_provider_id)
        if not p.enabled:
            raise APIError(409, "disabled", "a disabled provider cannot be the default")
        db.execute(update(LLMProvider).values(is_default=False))
        p.is_default = True
    record(db, "llm.defaults.update", user=user, details={k: (str(v) if isinstance(v, uuid.UUID) else v)
                                                         for k, v in changes.items()})
    db.commit()
    return _defaults_out(db)


@router.get("/admin/llm/interactions")
def list_interactions(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db),
                      _: User = Depends(require(Perm.LLM_ADMIN))) -> list[dict]:
    rows = db.scalars(select(AIInteraction).order_by(AIInteraction.created_at.desc()).limit(limit))
    return [interaction_out(i) for i in rows]


@router.get("/ai/status")
def ai_status(db: Session = Depends(get_db), _: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    """What the UI may offer; reveals no endpoint details."""
    row = settings_row(db)
    p = default_provider(db)
    out = {"ai_enabled": row.ai_enabled, "provider_configured": p is not None,
           "tasks": {t: task_enabled(row, t) and p is not None for t in TASKS}}
    db.commit()
    return out


@router.post("/compatibility-findings/{finding_id}/explain")
def explain(finding_id: uuid.UUID, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
            transport: httpx.BaseTransport | None = Depends(get_llm_transport),
            user: User = Depends(require(Perm.ENV_REVIEW))) -> dict:
    f = db.get(MigrationFinding, finding_id)
    if f is None:
        raise APIError(404, "not_found", "finding not found")
    load_project(db, user, f.project_id, Perm.ENV_REVIEW)
    snap = db.get(ADMSnapshot, f.snapshot_id) if f.snapshot_id else None
    secrets = SecretStore(db, crypto, None)
    try:
        out = explain_finding(db, f, snap.adm if snap else {}, user=user, api_key_lookup=secrets.get,
                              transport=transport)
    except AIUnavailable as exc:
        record(db, "ai.explain_finding", user=user, project_id=f.project_id, target_type="migration_finding",
               target_id=f.id, result="failure", details={"code": exc.code})
        db.commit()
        status = 409 if exc.code in ("ai_disabled", "no_provider", "unsupported_mode") else 502
        raise APIError(status, exc.code, exc.message) from exc
    record(db, "ai.explain_finding", user=user, project_id=f.project_id, target_type="migration_finding",
           target_id=f.id, details={"interaction_id": out["interaction_id"], "thinking": out["thinking"]})
    db.commit()
    return out

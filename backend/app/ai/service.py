"""Provider-neutral AI service (spec §11.2-§11.4).

AI is optional: every caller must handle ``AIUnavailable``. Inputs are
minimised and redacted; outputs are schema-validated, stripped of hidden
reasoning and command-like content, and kept separate from deterministic
findings (they never change a finding's status).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.redaction import MASK, is_sensitive_name, is_sensitive_value, redact_url_credentials
from app.models.entities import AIInteraction, LLMProvider, LLMSettings, MigrationFinding, User

from .config import ThinkingConfig, UnsupportedThinkingMode, effective_mode
from .providers import LLMError, ProviderSettings, chat, parse_json_content

TASKS = {
    "compatibility_explanation": "Compatibility explanation assistant",
    "compose_analysis": "Compose configuration analyst",
    "migration_planning": "Migration planning assistant",
    "manifest_review": "Manifest reviewer",
    "troubleshooting": "Deployment troubleshooting assistant",
}


class AIUnavailable(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


# ------------------------------------------------------------------ settings
def settings_row(db: Session) -> LLMSettings:
    row = db.get(LLMSettings, 1)
    if row is None:
        row = LLMSettings(id=1, ai_enabled=False, default_thinking_mode="auto", task_enabled={})
        db.add(row)
        db.flush()
    return row


def task_enabled(row: LLMSettings, task: str) -> bool:
    return bool(row.ai_enabled) and (row.task_enabled or {}).get(task, True)


def default_provider(db: Session) -> LLMProvider | None:
    return db.scalar(select(LLMProvider).where(LLMProvider.is_default.is_(True), LLMProvider.enabled.is_(True)))


def provider_settings(p: LLMProvider, api_key: str | None) -> ProviderSettings:
    return ProviderSettings(
        name=p.name, provider_type=p.provider_type, api_style=p.api_style, base_url=p.base_url, model=p.model,
        api_key=api_key, timeout_seconds=float(p.timeout_seconds), max_tokens=p.max_tokens, temperature=p.temperature,
        top_p=p.top_p, tls_verify=p.tls_verify, ca_cert_pem=p.ca_cert_pem, structured_output=p.structured_output,
        thinking=ThinkingConfig.model_validate(p.thinking_config or {}),
    )


def adapter_config_id(p: LLMProvider) -> str:
    """Identifier of the non-secret adapter configuration used for a request (reproducibility)."""
    cfg = {"provider_type": p.provider_type, "api_style": p.api_style, "base_url": p.base_url, "model": p.model,
           "max_tokens": p.max_tokens, "temperature": p.temperature, "top_p": p.top_p,
           "structured_output": p.structured_output, "thinking_config": p.thinking_config or {}}
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


# ----------------------------------------------------------------- redaction
def redact_for_llm(obj: Any, key: str | None = None) -> Any:
    """Defence in depth on top of the already secret-free ADM: mask anything that looks sensitive."""
    if isinstance(obj, dict):
        return {k: redact_for_llm(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_for_llm(v, key) for v in obj]
    if isinstance(obj, str):
        if key and is_sensitive_name(key) and obj not in ("", MASK):
            return MASK
        if is_sensitive_value(obj):
            return MASK
        return redact_url_credentials(obj)
    return obj


def service_context(adm: dict[str, Any], service: str) -> dict[str, Any]:
    """Relevant ADM section only: configuration shape and variable *names*, never values."""
    svc = (adm.get("services") or {}).get(service)
    if not svc:
        return {}
    env = svc.get("environment") or {}
    return {
        "name": service,
        "image": (svc.get("image") or {}).get("declared_reference"),
        "has_build": (svc.get("image") or {}).get("has_build"),
        "ports": [p.get("raw") for p in svc.get("ports") or []],
        "volumes": [{k: v.get(k) for k in ("type", "source", "target", "read_only")} for v in svc.get("volumes") or []],
        "security": svc.get("security"),
        "healthcheck": svc.get("healthcheck"),
        "resources": svc.get("resources"),
        "depends_on": svc.get("depends_on"),
        "restart": svc.get("restart"),
        "environment_variables": [{"name": n, "sensitive": v.get("is_sensitive"), "status": v.get("status")}
                                  for n, v in sorted(env.items())],
        "unmodelled_fields": sorted((svc.get("unmodelled_attributes") or {}).keys()),
    }


# -------------------------------------------------------------- explanation
class Explanation(BaseModel):
    explanation: str = Field(min_length=1, max_length=4000)
    risks: list[str] = Field(default_factory=list, max_length=10)
    suggested_actions: list[str] = Field(default_factory=list, max_length=10)
    confidence: Literal["low", "medium", "high"]


EXPLANATION_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["explanation", "risks", "suggested_actions", "confidence"],
    "properties": {
        "explanation": {"type": "string"},
        "risks": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
        "suggested_actions": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    },
}

SYSTEM_PROMPT = (
    "You are the compatibility explanation assistant of a Docker-to-OpenShift migration platform. "
    "Explain the deterministic finding you are given for an engineer. Rules: use only the evidence provided; "
    "do not invent environment variable values, image references or permissions; do not output shell commands, "
    "scripts or YAML; do not claim anything was deployed or fixed; recommend approvals rather than granting "
    "elevated permissions. Answer with a single JSON object with keys: explanation (string), risks (array of "
    "strings), suggested_actions (array of strings), confidence (low|medium|high)."
)

_COMMANDY = re.compile(r"```|^\s*[$#]\s|^\s*(sudo|oc|kubectl|docker|podman|curl|wget|rm|chmod|chown|bash|sh)\s",
                       re.M | re.I)


def _drop_commands(items: list[str]) -> tuple[list[str], int]:
    kept = [i for i in items if not _COMMANDY.search(i)]
    return kept, len(items) - len(kept)


def explain_finding(db: Session, finding: MigrationFinding, adm: dict[str, Any], *, user: User,
                    api_key_lookup: Any, transport: httpx.BaseTransport | None = None) -> dict[str, Any]:
    cfg = settings_row(db)
    task = "compatibility_explanation"
    if not task_enabled(cfg, task):
        raise AIUnavailable("ai_disabled", "AI assistance is disabled by the administrator")
    provider = default_provider(db)
    if provider is None:
        raise AIUnavailable("no_provider", "no enabled default LLM provider is configured")

    payload = redact_for_llm({
        "finding": {"rule_id": finding.rule_id, "severity": finding.severity, "component": finding.component,
                    "source_reference": {"file": finding.source_file, "line": finding.source_line},
                    "description": finding.description, "recommendation": finding.recommendation,
                    "evidence": finding.evidence or {}},
        "service": service_context(adm, finding.component),
        "platform_constraints": ["OpenShift restricted-v2 SCC by default", "images are never rebuilt",
                                 "air-gapped environment"],
    })
    mode = effective_mode(provider.thinking_mode, cfg.default_thinking_mode)
    interaction = AIInteraction(
        project_id=finding.project_id, provider_id=provider.id, task=task, target_type="migration_finding",
        target_id=str(finding.id), model=provider.model, adapter_config_id=adapter_config_id(provider),
        thinking_mode=mode, input_redacted=payload, status="pending", created_by=user.id,
    )
    db.add(interaction)
    settings = provider_settings(provider, api_key_lookup(provider.credential_ref) if provider.credential_ref else None)
    messages = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(payload, sort_keys=True)}]
    try:
        result = chat(settings, messages, mode, transport=transport, json_schema=EXPLANATION_SCHEMA)
    except UnsupportedThinkingMode as exc:
        interaction.status, interaction.error_code, interaction.error_message = "error", "unsupported_mode", str(exc)
        db.flush()
        raise AIUnavailable("unsupported_mode", str(exc)) from exc
    except LLMError as exc:
        interaction.status, interaction.error_code, interaction.error_message = "error", exc.code, exc.message
        db.flush()
        raise AIUnavailable(exc.code, f"LLM request failed: {exc.message}") from exc
    interaction.thinking_request = result.thinking["request"]
    interaction.latency_ms = result.latency_ms
    interaction.model = result.model or provider.model
    try:
        parsed = Explanation.model_validate(parse_json_content(result.content))
    except (ValueError, ValidationError) as exc:
        interaction.status, interaction.error_code = "invalid_output", "invalid_output"
        interaction.error_message = "model output did not match the required schema"
        db.flush()
        raise AIUnavailable("invalid_output", "the model's answer did not match the required schema; "
                                              "the deterministic finding is unaffected") from exc
    warnings: list[str] = []
    if result.thinking.get("warning"):
        warnings.append(result.thinking["warning"])
    actions, dropped_a = _drop_commands(parsed.suggested_actions)
    risks, dropped_r = _drop_commands(parsed.risks)
    explanation = parsed.explanation if not _COMMANDY.search(parsed.explanation) else _COMMANDY.sub("", parsed.explanation)
    if dropped_a or dropped_r:
        warnings.append(f"removed {dropped_a + dropped_r} item(s) containing command-like content")
    output = {"explanation": explanation, "risks": risks, "suggested_actions": actions,
              "confidence": parsed.confidence}
    interaction.output, interaction.status = output, "ok"
    db.flush()
    return {
        "ai_generated": True,
        "label": "AI suggestion — not an approved configuration; the deterministic finding is unchanged",
        "interaction_id": str(interaction.id), "provider": provider.name, "model": interaction.model,
        "thinking": {"mode": mode, "request": result.thinking["request"]}, "warnings": warnings,
        "suggestion": output,
    }


def interaction_out(i: AIInteraction) -> dict[str, Any]:
    return {"id": str(i.id), "project_id": str(i.project_id) if i.project_id else None,
            "provider_id": str(i.provider_id) if i.provider_id else None, "task": i.task,
            "target_type": i.target_type, "target_id": i.target_id, "model": i.model,
            "adapter_config_id": i.adapter_config_id, "thinking_mode": i.thinking_mode,
            "thinking_request": i.thinking_request, "status": i.status, "error_code": i.error_code,
            "error_message": i.error_message, "latency_ms": i.latency_ms, "output": i.output,
            "created_at": i.created_at.isoformat() if i.created_at else None}

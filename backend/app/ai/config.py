"""Validated LLM adapter configuration (spec §11.1, §11.1.1).

Thinking/reasoning control has no universal parameter. Administrators map
each mode to a provider/model-specific request parameter through this
validated structure — never through arbitrary code or free-form JSON merges.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

ProviderType = Literal["vllm", "ollama", "openai_compatible"]
ApiStyle = Literal["openai", "ollama_native"]
ThinkingMode = Literal["auto", "enabled", "disabled"]
ProviderThinkingMode = Literal["inherit", "auto", "enabled", "disabled"]
StructuredOutput = Literal["none", "json_object", "json_schema"]

# Request keys a thinking mapping may never set or override.
RESERVED_PARAMS = {
    "model", "messages", "prompt", "stream", "max_tokens", "max_completion_tokens", "temperature", "top_p",
    "tools", "tool_choice", "functions", "function_call", "response_format", "format", "n", "stop", "seed",
    "logprobs", "user", "options", "chat_template_kwargs", "keep_alive", "num_predict", "system", "template",
}


class ThinkingParam(BaseModel):
    """One request parameter that selects a thinking mode."""

    location: Literal["body", "chat_template_kwargs", "options"] = Field(
        description="body: top-level request field (e.g. vLLM `reasoning_effort`, Ollama `think`); "
                    "chat_template_kwargs: vLLM chat template argument (e.g. `enable_thinking`); "
                    "options: Ollama native `options` entry")
    param: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
    value: bool | int | float | str

    @field_validator("param")
    @classmethod
    def _not_reserved(cls, v: str) -> str:
        if v in RESERVED_PARAMS:
            raise ValueError(f"`{v}` is a reserved request parameter and cannot be used for thinking control")
        return v

    @field_validator("value")
    @classmethod
    def _short(cls, v: bool | int | float | str) -> bool | int | float | str:
        if isinstance(v, str) and len(v) > 64:
            raise ValueError("value must be at most 64 characters")
        return v


class ThinkingConfig(BaseModel):
    """Mapping of explicit modes to parameters. `auto` never sends a parameter."""

    enabled: ThinkingParam | None = None
    disabled: ThinkingParam | None = None
    fallback: Literal["fail", "omit_with_warning"] = "fail"
    notes: str | None = Field(default=None, max_length=1000)


class UnsupportedThinkingMode(Exception):
    """The requested mode has no configured mapping and the fallback is `fail`."""


def effective_mode(provider_mode: str, global_default: str) -> str:
    return global_default if provider_mode == "inherit" else provider_mode


def api_style_for(provider_type: str, requested: str | None) -> str:
    if provider_type in ("vllm", "openai_compatible"):
        return "openai"
    return requested or "ollama_native"

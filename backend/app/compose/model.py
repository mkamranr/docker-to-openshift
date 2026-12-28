"""Result types produced by the Compose resolver.

These hold plaintext values in memory only. Persistence and API layers are
responsible for splitting sensitive values into the encrypted secret store and
masking them on output.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    code: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None
    service: str | None = None
    variable: str | None = None


@dataclass
class AttributeContribution:
    file: str
    line: int | None
    action: Literal["defined", "merged", "overridden", "reset"]


@dataclass
class EnvCandidate:
    """One definition of a variable for a service (or for interpolation)."""

    variable_name: str
    scope: Literal["compose_invocation", "service"]
    source_type: Literal["invocation_override", "interpolation_env_file", "env_file", "compose_environment"]
    source_file: str | None
    source_line: int | None
    raw_value: str | None
    resolved_value: str | None
    is_interpolation: bool
    resolution_status: Literal["resolved", "empty", "unresolved", "error"]
    references: list[str] = field(default_factory=list)  # interpolation variables used
    precedence: int = 0
    note: str | None = None
    is_sensitive: bool = False


@dataclass
class EnvVariable:
    name: str
    effective: EnvCandidate | None
    candidates: list[EnvCandidate]  # lowest precedence first
    status: Literal["resolved", "empty", "unresolved", "needs_review", "error"]
    is_sensitive: bool = False

    @property
    def overridden(self) -> list[EnvCandidate]:
        return [c for c in self.candidates if c is not self.effective]

    @property
    def value(self) -> str | None:
        return self.effective.resolved_value if self.effective else None


@dataclass
class EnvFileRef:
    declared_path: str
    resolved_path: str | None
    required: bool
    exists: bool
    declared_in: str
    line: int | None


@dataclass
class ResolvedService:
    name: str
    definition: dict[str, Any]
    provenance: dict[str, list[AttributeContribution]]
    environment: dict[str, EnvVariable]
    env_files: list[EnvFileRef]
    defined_in: list[str]
    enabled: bool = True
    image: str | None = None
    has_build: bool = False

    def env_values(self) -> dict[str, str | None]:
        return {k: v.value for k, v in self.environment.items()}


@dataclass
class InterpolationUse:
    variable: str
    file: str
    line: int | None
    path: str
    found: bool
    used_fallback: bool
    source: str | None


@dataclass
class ResolvedInvocation:
    project_name: str
    project_directory: str
    compose_files: list[str]
    profiles: list[str]
    interpolation_env: dict[str, EnvVariable]
    interpolation_uses: list[InterpolationUse]
    services: dict[str, ResolvedService]
    top_level: dict[str, Any]
    findings: list[Finding]
    files_read: list[str]

    @property
    def enabled_services(self) -> dict[str, ResolvedService]:
        return {k: v for k, v in self.services.items() if v.enabled}

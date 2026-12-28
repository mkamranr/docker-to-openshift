"""Application Deployment Model (ADM) — versioned, JSON-serializable (spec §6).

All source formats normalize into this model. It is *not* lossy: source file
references, order, provenance, overrides and observed runtime data are kept.
Sensitive values never appear in the ADM; they are replaced by a secret
reference and a keyed fingerprint.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ADM_SCHEMA_VERSION = "adm/v1"


class SourceRef(BaseModel):
    file: str | None = None
    line: int | None = None


class AttributeContribution(BaseModel):
    file: str
    line: int | None = None
    action: Literal["defined", "merged", "overridden", "reset"]


class EnvironmentVariableDefinition(BaseModel):
    variable_name: str
    scope: Literal["project", "compose_invocation", "compose_file", "service", "container", "runtime_target"]
    source_type: str
    source_file: str | None = None
    source_line: int | None = None
    raw_value: str | None = None  # omitted when sensitive
    resolved_value: str | None = None  # omitted when sensitive
    secret_ref: str | None = None
    fingerprint: str | None = None
    is_sensitive: bool = False
    is_interpolation: bool = False
    references: list[str] = Field(default_factory=list)
    precedence: int = 0
    resolution_status: str
    note: str | None = None


class EnvironmentVariable(BaseModel):
    name: str
    status: str
    is_sensitive: bool
    effective_index: int | None = None  # index into definitions
    definitions: list[EnvironmentVariableDefinition]


class EnvironmentSource(BaseModel):
    declared_path: str
    resolved_path: str | None
    required: bool = True
    exists: bool
    declared_in: str
    line: int | None = None
    kind: Literal["interpolation", "service_env_file"] = "service_env_file"


class PortMapping(BaseModel):
    raw: str
    host_ip: str | None = None
    published: str | None = None
    target: int | str
    protocol: str = "tcp"


class VolumeMount(BaseModel):
    raw: str
    type: Literal["volume", "bind", "tmpfs", "anonymous", "npipe", "cluster", "image"]
    source: str | None = None
    target: str
    read_only: bool = False


class HealthCheck(BaseModel):
    test: list[str] | str | None = None
    interval: str | None = None
    timeout: str | None = None
    retries: int | None = None
    start_period: str | None = None
    disabled: bool = False


class ResourceConstraint(BaseModel):
    cpu_limit: str | None = None
    memory_limit: str | None = None
    cpu_reservation: str | None = None
    memory_reservation: str | None = None


class SecurityRequirement(BaseModel):
    user: str | None = None
    privileged: bool = False
    cap_add: list[str] = Field(default_factory=list)
    cap_drop: list[str] = Field(default_factory=list)
    network_mode: str | None = None
    pid: str | None = None
    ipc: str | None = None
    devices: list[str] = Field(default_factory=list)
    security_opt: list[str] = Field(default_factory=list)
    read_only_root_fs: bool = False


class Dependency(BaseModel):
    service: str
    condition: str = "service_started"


class ImageReference(BaseModel):
    declared_reference: str | None
    has_build: bool = False
    observed_reference: str | None = None
    observed_image_id: str | None = None
    repo_digests: list[str] = Field(default_factory=list)
    matches_declared: bool | None = None


class Service(BaseModel):
    name: str
    enabled: bool = True
    profiles: list[str] = Field(default_factory=list)
    defined_in: list[str] = Field(default_factory=list)
    image: ImageReference
    command: list[str] | str | None = None
    entrypoint: list[str] | str | None = None
    working_dir: str | None = None
    ports: list[PortMapping] = Field(default_factory=list)
    expose: list[str] = Field(default_factory=list)
    volumes: list[VolumeMount] = Field(default_factory=list)
    networks: dict[str, list[str]] = Field(default_factory=dict)  # network -> aliases
    static_addresses: dict[str, list[str]] = Field(default_factory=dict)  # network -> ipv4/ipv6 addresses
    depends_on: list[Dependency] = Field(default_factory=list)
    healthcheck: HealthCheck | None = None
    restart: str | None = None
    replicas: int | None = None  # deploy.replicas or legacy `scale`; None when not declared
    resources: ResourceConstraint = Field(default_factory=ResourceConstraint)
    security: SecurityRequirement = Field(default_factory=SecurityRequirement)
    labels: dict[str, str | None] = Field(default_factory=dict)
    environment: dict[str, EnvironmentVariable] = Field(default_factory=dict)
    env_files: list[EnvironmentSource] = Field(default_factory=list)
    provenance: dict[str, list[AttributeContribution]] = Field(default_factory=dict)
    unmodelled_attributes: dict[str, Any] = Field(default_factory=dict)


class ComposeFileRef(BaseModel):
    path: str
    order: int
    sha256: str | None = None


class ComposeInvocation(BaseModel):
    name: str
    project_name: str
    project_directory: str
    compose_files: list[ComposeFileRef]
    interpolation_env_files: list[str] | None = None
    profiles: list[str] = Field(default_factory=list)
    interpolation_environment: dict[str, EnvironmentVariable] = Field(default_factory=dict)
    equivalent_command: list[str] = Field(default_factory=list)


class RuntimeEnvValue(BaseModel):
    value: str | None = None  # None when sensitive
    is_sensitive: bool = False
    fingerprint: str | None = None
    secret_ref: str | None = None


class ContainerObservation(BaseModel):
    """Observed runtime configuration of one container (``docker inspect``)."""

    container_id: str
    name: str
    state: str | None = None
    source_host: str | None = None
    observed_at: datetime | None = None
    image_reference: str | None = None
    image_id: str | None = None
    created: str | None = None
    started_at: str | None = None
    command: list[str] | None = None
    entrypoint: list[str] | None = None
    user: str | None = None
    working_dir: str | None = None
    env: dict[str, RuntimeEnvValue] = Field(default_factory=dict)
    labels: dict[str, str] = Field(default_factory=dict)
    compose_project: str | None = None
    compose_service: str | None = None
    compose_working_dir: str | None = None
    compose_config_files: list[str] = Field(default_factory=list)
    ports: list[PortMapping] = Field(default_factory=list)
    mounts: list[VolumeMount] = Field(default_factory=list)
    networks: dict[str, list[str]] = Field(default_factory=dict)
    restart_policy: str | None = None
    privileged: bool = False
    network_mode: str | None = None
    cap_add: list[str] = Field(default_factory=list)
    healthcheck: HealthCheck | None = None
    memory_limit: int | None = None
    nano_cpus: int | None = None


class ImageObservation(BaseModel):
    image_id: str
    repo_tags: list[str] = Field(default_factory=list)
    repo_digests: list[str] = Field(default_factory=list)
    os: str | None = None
    architecture: str | None = None
    variant: str | None = None
    size: int | None = None
    created: str | None = None
    entrypoint: list[str] | None = None
    cmd: list[str] | None = None
    user: str | None = None
    # Image default environment as {name: sha256(value)} - values are never stored. Lets the runtime
    # model leave variables that merely repeat the image's own ENV out of the target configuration.
    env_digests: dict[str, str] = Field(default_factory=dict)
    exposed_ports: list[str] = Field(default_factory=list)
    volumes: list[str] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    source_location: str | None = None


class Finding(BaseModel):
    code: str
    severity: str
    message: str
    source_reference: SourceRef = Field(default_factory=SourceRef)
    service: str | None = None
    variable: str | None = None


class SourceFileRecord(BaseModel):
    path: str
    sha256: str


class ApplicationModel(BaseModel):
    schema_version: str = ADM_SCHEMA_VERSION
    generated_at: datetime
    project_id: str | None = None
    invocation: ComposeInvocation | None = None
    services: dict[str, Service] = Field(default_factory=dict)
    volumes: dict[str, Any] = Field(default_factory=dict)
    networks: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Any] = Field(default_factory=dict)
    configs: dict[str, Any] = Field(default_factory=dict)
    containers: list[ContainerObservation] = Field(default_factory=list)
    images: list[ImageObservation] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    files_read: list[SourceFileRecord] = Field(default_factory=list)

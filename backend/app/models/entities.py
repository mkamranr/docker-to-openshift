"""SQLAlchemy ORM entities (spec §16).

Conventions: UUID primary keys, created/updated timestamps, soft deletion
where appropriate, artifact *content* kept in the artifact store (encrypted),
and no plaintext secrets in general-purpose columns.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON, BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint, Uuid,
    text,
)
from sqlalchemy import Float as sa_Float
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


def pk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


# --------------------------------------------------------------------- auth/RBAC
class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = pk()
    username: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255))
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(50), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # `local`: password checked here; `ad`: password checked by Active Directory (bind as the user), never stored.
    auth_source: Mapped[str] = mapped_column(String(20), default="local", server_default="local", nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    user: Mapped[User] = relationship()


class ProjectMember(Base):
    __tablename__ = "project_members"
    __table_args__ = (UniqueConstraint("project_id", "user_id"),)
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(50), nullable=False)


# ---------------------------------------------------------------------- projects
class Project(TimestampMixin, Base):
    __tablename__ = "projects"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SourceFile(TimestampMixin, Base):
    """One immutable version of an uploaded/discovered source file."""

    __tablename__ = "source_files"
    __table_args__ = (UniqueConstraint("project_id", "path", "version"),)
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="unassigned")  # compose|env|inspect|other|unassigned
    suggested_role: Mapped[str | None] = mapped_column(String(30))
    logical_name: Mapped[str | None] = mapped_column(String(200))
    origin: Mapped[str] = mapped_column(String(30), default="upload")  # upload|archive|source_server
    origin_detail: Mapped[str | None] = mapped_column(String(1024))
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class ComposeInvocation(TimestampMixin, Base):
    __tablename__ = "compose_invocations"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    compose_files: Mapped[list[str]] = mapped_column(JSON, nullable=False)  # ordered snapshot paths
    project_directory: Mapped[str | None] = mapped_column(String(1024))
    env_files: Mapped[list[str] | None] = mapped_column(JSON)  # None => default .env
    profiles: Mapped[list[str]] = mapped_column(JSON, default=list)
    project_name: Mapped[str | None] = mapped_column(String(200))
    # name -> {"value": str} for non-sensitive, {"secret_ref": id} for sensitive.
    overrides: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # "<context>|<VAR>" -> bool, where context is "service/<name>" or "invocation/<name>".
    sensitivity_overrides: Mapped[dict[str, bool]] = mapped_column(JSON, default=dict)
    approval_status: Mapped[str] = mapped_column(String(30), default="draft")
    # Per-service migration baseline (spec §5.8): {service: {baseline, reason, selected_by, selected_at}}
    runtime_baselines: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # Set when the files were discovered on a source host: compose_files / project_directory are host paths
    # there, which enables the `docker compose config` cross-check (spec §5.4).
    source_server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    # Snapshot version the compatibility analysis last ran against (evidence for the migration state machine).
    analyzed_snapshot_version: Mapped[int | None] = mapped_column(Integer)
    # "compose": resolved from Compose files. "runtime": built from discovered running containers
    # (docker inspect) listed in runtime_container_ids (project ContainerRecord ids, in service order).
    origin: Mapped[str] = mapped_column(String(20), default="compose", server_default="compose", nullable=False)
    runtime_container_ids: Mapped[list[str] | None] = mapped_column(JSON)


class ADMSnapshot(Base):
    """Immutable, versioned ADM produced by resolving an invocation."""

    __tablename__ = "adm_snapshots"
    __table_args__ = (UniqueConstraint("invocation_id", "version"),)
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compose_invocations.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(20), nullable=False)
    source_file_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    adm: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)  # secret-free by construction
    finding_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ServiceRecord(Base):
    __tablename__ = "services"
    id: Mapped[uuid.UUID] = pk()
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("adm_snapshots.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compose_invocations.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    declared_image: Mapped[str | None] = mapped_column(String(1024))
    has_build: Mapped[bool] = mapped_column(Boolean, default=False)


class EnvironmentDefinition(Base):
    """One definition of a variable with full provenance (spec §5.7, §16.2)."""

    __tablename__ = "environment_definitions"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("adm_snapshots.id", ondelete="CASCADE"), nullable=False)
    compose_invocation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compose_invocations.id", ondelete="CASCADE"))
    service_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("services.id", ondelete="CASCADE"))
    service_name: Mapped[str | None] = mapped_column(String(200))
    variable_name: Mapped[str] = mapped_column(String(255), nullable=False)
    scope: Mapped[str] = mapped_column(String(30), nullable=False)
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)
    source_file: Mapped[str | None] = mapped_column(String(1024))
    source_line: Mapped[int | None] = mapped_column(Integer)
    value_reference: Mapped[str | None] = mapped_column(Text)  # plaintext ONLY when not sensitive
    raw_value: Mapped[str | None] = mapped_column(Text)  # plaintext ONLY when not sensitive
    protected_value_reference: Mapped[str | None] = mapped_column(String(100))  # secret_values id
    fingerprint: Mapped[str | None] = mapped_column(String(100))
    is_sensitive: Mapped[bool] = mapped_column(Boolean, default=False)
    sensitivity_source: Mapped[str] = mapped_column(String(20), default="auto")  # auto|user
    is_interpolation: Mapped[bool] = mapped_column(Boolean, default=False)
    is_effective: Mapped[bool] = mapped_column(Boolean, default=False)
    resolution_status: Mapped[str] = mapped_column(String(30), nullable=False)
    variable_status: Mapped[str] = mapped_column(String(30), nullable=False)
    precedence: Mapped[int] = mapped_column(Integer, default=0)
    precedence_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    overridden_by_definition_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TargetEnvOverride(TimestampMixin, Base):
    """User-defined target-specific mapping/value; never alters the source snapshot (spec §5.9)."""

    __tablename__ = "target_env_overrides"
    __table_args__ = (UniqueConstraint("invocation_id", "service_name", "variable_name"),)
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compose_invocations.id", ondelete="CASCADE"))
    service_name: Mapped[str] = mapped_column(String(200), nullable=False)
    variable_name: Mapped[str] = mapped_column(String(255), nullable=False)
    # configmap|secret|existing_secret|existing_configmap|override|omit
    target_kind: Mapped[str] = mapped_column(String(30), nullable=False)
    value: Mapped[str | None] = mapped_column(Text)  # non-sensitive only
    protected_value_reference: Mapped[str | None] = mapped_column(String(100))
    reference_name: Mapped[str | None] = mapped_column(String(255))
    reference_key: Mapped[str | None] = mapped_column(String(255))
    reason: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


# ------------------------------------------------------------- runtime/sources
class SourceServer(TimestampMixin, Base):
    __tablename__ = "source_servers"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(150), nullable=False)
    auth_secret_ref: Mapped[str | None] = mapped_column(String(100))  # private key in secret store
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(200))
    allowed_roots: Mapped[list[str]] = mapped_column(JSON, default=list)
    use_sudo: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_test_status: Mapped[str | None] = mapped_column(String(30))
    last_test_message: Mapped[str | None] = mapped_column(Text)
    last_discovery_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ServerEnrollment(TimestampMixin, Base):
    """One-command server enrollment: a single-use token for a script that prepares a Docker server.

    The platform generates the SSH key pair (private key in the secret store). The script installs the
    public key and reports the server's own SSH host keys, so the host key is verified, never trusted on
    first use.
    """

    __tablename__ = "server_enrollments"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    platform_url: Mapped[str] = mapped_column(String(500), nullable=False)
    host_override: Mapped[str | None] = mapped_column(String(255))
    allowed_roots: Mapped[list[str]] = mapped_column(JSON, default=list)
    restrict_from_ip: Mapped[str | None] = mapped_column(String(64))
    username: Mapped[str] = mapped_column(String(150), nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    key_secret_ref: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    message: Mapped[str | None] = mapped_column(Text)
    server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ContainerRecord(Base):
    __tablename__ = "containers"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    source_server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    container_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    state: Mapped[str | None] = mapped_column(String(30))
    image_reference: Mapped[str | None] = mapped_column(String(1024))
    image_id: Mapped[str | None] = mapped_column(String(128))
    compose_project: Mapped[str | None] = mapped_column(String(255))
    compose_service: Mapped[str | None] = mapped_column(String(255))
    observation: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)  # redacted ContainerObservation
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ImageRecord(TimestampMixin, Base):
    __tablename__ = "images"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    image_id: Mapped[str] = mapped_column(String(128), nullable=False)
    repo_tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    repo_digests: Mapped[list[str]] = mapped_column(JSON, default=list)
    os: Mapped[str | None] = mapped_column(String(50))
    architecture: Mapped[str | None] = mapped_column(String(50))
    variant: Mapped[str | None] = mapped_column(String(50))
    size: Mapped[int | None] = mapped_column(Integer)
    archive_sha256: Mapped[str | None] = mapped_column(String(64))
    source_location: Mapped[str | None] = mapped_column(String(1024))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    transfer_status: Mapped[str] = mapped_column(String(30), default="not_started")
    verification_status: Mapped[str] = mapped_column(String(30), default="not_verified")


class ContainerGroup(TimestampMixin, Base):
    """User-defined logical application boundary (spec §7A.3)."""

    __tablename__ = "container_groups"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    container_record_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    compose_projects: Mapped[list[str]] = mapped_column(JSON, default=list)
    invocation_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    target_cluster: Mapped[str | None] = mapped_column(String(255))
    target_namespace: Mapped[str | None] = mapped_column(String(253))
    mixed_projects_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)


# ------------------------------------------------------------- secrets & audit
class SecretValue(Base):
    __tablename__ = "secret_values"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    context: Mapped[str] = mapped_column(String(512), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MigrationFinding(TimestampMixin, Base):
    """Compatibility finding (spec §9.2, table `migration_findings` per §16).

    Identity is (invocation, fingerprint) so review status survives re-analysis.
    `fixed` is reserved for validation of the resulting configuration (Phase 3).
    """

    __tablename__ = "migration_findings"
    __table_args__ = (UniqueConstraint("invocation_id", "fingerprint"),)
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compose_invocations.id", ondelete="CASCADE"),
                                                     nullable=False)
    migration_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # linked once migrations exist (Phase 3)
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("adm_snapshots.id", ondelete="SET NULL"))
    snapshot_version: Mapped[int | None] = mapped_column(Integer)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(20), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    component: Mapped[str] = mapped_column(String(200), nullable=False)
    source_file: Mapped[str | None] = mapped_column(String(1024))
    source_line: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    auto_fix_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(40), default="open", nullable=False)
    resolution_reason: Mapped[str | None] = mapped_column(Text)
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detected: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    history: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------- AI service
class LLMProvider(TimestampMixin, Base):
    """Administrator-configured LLM connection (spec §11.1). The API key lives in `secret_values`."""

    __tablename__ = "llm_providers"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    provider_type: Mapped[str] = mapped_column(String(30), nullable=False)  # vllm | ollama | openai_compatible
    api_style: Mapped[str] = mapped_column(String(30), nullable=False)  # openai | ollama_native
    base_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    model: Mapped[str] = mapped_column(String(255), nullable=False)
    credential_ref: Mapped[str | None] = mapped_column(String(64))
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=120)
    max_tokens: Mapped[int] = mapped_column(Integer, default=4096)
    temperature: Mapped[float | None] = mapped_column(sa_Float)
    top_p: Mapped[float | None] = mapped_column(sa_Float)
    tls_verify: Mapped[bool] = mapped_column(Boolean, default=True)
    ca_cert_pem: Mapped[str | None] = mapped_column(Text)
    structured_output: Mapped[str] = mapped_column(String(20), default="none")
    thinking_mode: Mapped[str] = mapped_column(String(20), default="inherit")
    thinking_config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    last_test: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    last_thinking_tests: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # mode -> result


class LLMSettings(Base):
    """Global AI settings (single row, id=1)."""

    __tablename__ = "llm_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ai_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    default_thinking_mode: Mapped[str] = mapped_column(String(20), default="auto", nullable=False)
    task_enabled: Mapped[dict[str, bool]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class DirectorySettings(Base):
    """Active Directory sign-in (single row, id=1). Users authenticate by binding as themselves:
    no directory service account, and no AD password is ever stored."""

    __tablename__ = "directory_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    hosts: Mapped[str] = mapped_column(String(1000), default="", server_default="", nullable=False)  # comma-separated
    port: Mapped[int | None] = mapped_column(Integer)  # None = 636 for LDAPS, 389 otherwise
    security: Mapped[str] = mapped_column(String(20), default="ldaps", server_default="ldaps", nullable=False)
    allow_plain: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), nullable=False)
    ca_cert_pem: Mapped[str | None] = mapped_column(Text)  # public CA certificate(s); empty = system trust store
    domain: Mapped[str] = mapped_column(String(255), default="", server_default="", nullable=False)  # UPN suffix
    netbios: Mapped[str | None] = mapped_column(String(15))  # optional, accepts CORP\\user
    base_dn: Mapped[str | None] = mapped_column(String(1000))  # profile lookup; default derived from the domain
    default_role: Mapped[str] = mapped_column(String(50), default="viewer", server_default="viewer", nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10, server_default="10", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(200))


class PlatformSettings(Base):
    """Global platform settings set by an administrator (single row, id=1)."""

    __tablename__ = "platform_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Where migrated workloads pull their (copied, never rebuilt) images from:
    # `internal` = OpenShift internal registry of the target namespace, `source` = the Docker references
    # unchanged, otherwise a registry prefix (may contain `{namespace}`).
    image_registry: Mapped[str] = mapped_column(String(300), default="internal", server_default="internal",
                                                nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(200))


class AIInteraction(Base):
    """One AI request (spec §11.1.1): reproducibility metadata, no credentials, no hidden reasoning."""

    __tablename__ = "ai_interactions"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    provider_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("llm_providers.id", ondelete="SET NULL"))
    task: Mapped[str] = mapped_column(String(60), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(60))
    target_id: Mapped[str | None] = mapped_column(String(64))
    model: Mapped[str | None] = mapped_column(String(255))
    adapter_config_id: Mapped[str] = mapped_column(String(64), nullable=False)
    thinking_mode: Mapped[str] = mapped_column(String(20), nullable=False)
    thinking_request: Mapped[str | None] = mapped_column(String(30))
    input_redacted: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    output: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(60))
    error_message: Mapped[str | None] = mapped_column(Text)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ComposeConfigCheck(Base):
    """Result of comparing `docker compose config` on the source host with the platform's resolution.

    The CLI output contains plaintext values; it is compared in memory and never stored.
    The report holds attribute names, statuses and non-sensitive values only.
    """

    __tablename__ = "compose_config_checks"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compose_invocations.id", ondelete="CASCADE"), nullable=False)
    snapshot_version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(30), nullable=False)  # match | differences | partial | unavailable | failed
    compose_version: Mapped[str | None] = mapped_column(String(100))
    report: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


JOB_ACTIVE = ("queued", "running")


class Job(Base):
    """Persistent job journal (spec §4 "Celery + Redis, or an equivalent persistent job system", §25).

    ``params`` holds typed, validated, non-secret arguments only (ids and flags). A lease token
    guards every state change so a job reclaimed after a lost worker cannot be overwritten by it.
    """

    __tablename__ = "jobs"
    __table_args__ = (
        # Duplicate prevention: at most one active job per (type, params).
        Index("uq_jobs_active_dedupe", "dedupe_key", unique=True,
              postgresql_where=text("status IN ('queued', 'running')"),
              sqlite_where=text("status IN ('queued', 'running')")),
        Index("ix_jobs_status_created", "status", "created_at"),
    )
    id: Mapped[uuid.UUID] = pk()
    type: Mapped[str] = mapped_column(String(60), nullable=False)
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    source_server_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_servers.id", ondelete="SET NULL"))
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    dedupe_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    message: Mapped[str | None] = mapped_column(Text)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    error_code: Mapped[str | None] = mapped_column(String(60))
    error_message: Mapped[str | None] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=900, nullable=False)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    retry_of: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    lease_token: Mapped[str | None] = mapped_column(String(64))
    worker_id: Mapped[str | None] = mapped_column(String(200))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class JobEvent(Base):
    """Progress/log events streamed over SSE. Messages are written by typed handlers and redacted."""

    __tablename__ = "job_events"
    # Monotonic id: used as the SSE event id / resume cursor (Last-Event-ID).
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)  # status | progress | log
    level: Mapped[str] = mapped_column(String(10), default="info", nullable=False)
    message: Mapped[str] = mapped_column(Text, default="")
    progress: Mapped[int | None] = mapped_column(Integer)
    data: Mapped[dict[str, Any] | None] = mapped_column(JSON)


# ------------------------------------------------------------------ migrations
class Migration(TimestampMixin, Base):
    """One migration of one resolved Compose invocation to one target namespace (spec §14).

    `state` changes only through app.migration.state (backend-enforced state machine).
    The plan is pinned to a snapshot version; resolving a newer snapshot makes the plan stale.
    """

    __tablename__ = "migrations"
    id: Mapped[uuid.UUID] = pk()
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    invocation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compose_invocations.id", ondelete="CASCADE"),
                                                     nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    state: Mapped[str] = mapped_column(String(40), nullable=False, default="DRAFT")
    snapshot_version: Mapped[int | None] = mapped_column(Integer)  # pinned ADM snapshot
    target_cluster: Mapped[str | None] = mapped_column(String(255))
    target_namespace: Mapped[str | None] = mapped_column(String(63))
    plan: Mapped[dict[str, Any] | None] = mapped_column(JSON)  # app.migration.plan.MigrationPlan, secret-free
    plan_revision: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_reason: Mapped[str | None] = mapped_column(Text)
    state_history: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    # Approval request/decision bound to one manifest digest: submitted_by/at, manifest_version, digest,
    # comment, decision (approved|rejected|withdrawn), decided_by/at, reason.
    approval: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class ManifestSet(Base):
    """Immutable, versioned output of the deterministic renderer (spec §10.4, §15.8)."""

    __tablename__ = "manifest_sets"
    __table_args__ = (UniqueConstraint("migration_id", "version"),)
    id: Mapped[uuid.UUID] = pk()
    migration_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("migrations.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot_version: Mapped[int] = mapped_column(Integer, nullable=False)
    plan_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    digest: Mapped[str] = mapped_column(String(64), nullable=False)  # sha256 over all files (deterministic)
    files: Mapped[dict[str, str]] = mapped_column(JSON, nullable=False)  # path -> content; placeholders, no secrets
    warnings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Latest offline validation of this exact set (app.migration.validate); deterministic, secret-free.
    validation: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class AuditLog(Base):
    """Append-only from the application's perspective (no update/delete paths)."""

    __tablename__ = "audit_logs"
    id: Mapped[uuid.UUID] = pk()
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    username: Mapped[str | None] = mapped_column(String(150))
    project_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(50))
    target_id: Mapped[str | None] = mapped_column(String(100))
    result: Mapped[str] = mapped_column(String(20), default="success")
    correlation_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

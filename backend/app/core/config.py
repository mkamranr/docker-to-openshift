"""Application settings (environment variables prefixed with ``CMP_``)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CMP_", env_file=".env", extra="ignore")

    environment: str = "development"
    database_url: str = "postgresql+psycopg://cmp:cmp@localhost:5432/cmp"
    # Fernet key (urlsafe base64, 32 bytes). Required; generate with
    # `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
    master_key: str = Field(default="", repr=False)
    artifact_dir: Path = Path("./data/artifacts")
    session_ttl_minutes: int = 480
    max_upload_bytes: int = 50 * 1024 * 1024
    max_archive_members: int = 5000
    login_max_failures: int = 5
    login_lockout_seconds: int = 300
    bootstrap_admin_username: str | None = None
    bootstrap_admin_password: str | None = Field(default=None, repr=False)
    cors_origins: list[str] = Field(default_factory=list)
    ssh_connect_timeout_seconds: float = 10.0
    ssh_command_timeout_seconds: float = 120.0
    source_max_file_bytes: int = 1024 * 1024
    target_architecture: str = "amd64"  # OpenShift node architecture used by the image architecture rule
    # Optional offline kubeconform (binary + schema location, e.g. a mirrored schema directory). When unset
    # only the built-in structural schema runs; the report states which engines ran.
    kubeconform_path: str | None = None
    kubeconform_schema_location: str | None = None
    kubeconform_kubernetes_version: str | None = None
    # Background jobs: "inline" runs a worker thread pool inside the API process (single-container/dev),
    # "worker" leaves jobs queued for `python -m app.jobs.worker` (deployment), "eager" runs at submit (tests).
    job_execution: Literal["inline", "worker", "eager"] = "inline"
    job_concurrency: int = Field(default=2, ge=1, le=64)
    job_poll_interval_seconds: float = Field(default=1.0, gt=0)
    job_heartbeat_seconds: float = Field(default=10.0, gt=0)
    # A running job whose heartbeat is older than this is treated as interrupted (worker lost).
    job_stale_after_seconds: float = Field(default=120.0, gt=0)


@lru_cache
def get_settings() -> Settings:
    return Settings()

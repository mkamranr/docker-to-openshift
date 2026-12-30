"""Simple container migration API: pick discovered containers -> one namespace -> OpenShift YAML."""

from __future__ import annotations

import re
import uuid
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm, has_permission
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.migration.k8s import is_label
from app.models.entities import Migration, SourceServer, User
from app.services import migrations as msvc
from app.services import quick
from app.services.resolution import RuntimeSourceMissing
from app.services.stores import ArtifactStore

from .deps import APIError, get_artifacts, get_crypto, get_settings_dep, load_project, require
from .migrations import _kubeconform
from .settings import settings_row as platform_settings

router = APIRouter(tags=["quick-migrations"])


class TargetIn(BaseModel):
    # The image registry is NOT chosen here: it is the administrator's platform setting (Settings page).
    external_access: Literal["route", "loadbalancer", "none"] = "route"
    load_balancer_ip: str | None = Field(default=None, max_length=15)
    load_balancer_port: int = Field(default=80, ge=1, le=65535)  # external port of the main published port
    # steps: numbered files in deployment order (01-namespace, 02-pvc, ...); single: one file to `oc apply -f`
    layout: Literal["steps", "single"] = "steps"

    @field_validator("load_balancer_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        v = (v or "").strip() or None
        if v and not re.fullmatch(r"((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)", v):
            raise ValueError("not an IPv4 address")
        return v


class QuickIn(TargetIn):
    source_server_id: uuid.UUID
    container_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=100)
    target_namespace: str

    @field_validator("target_namespace")
    @classmethod
    def _ns(cls, v: str) -> str:
        if not is_label(v):
            raise ValueError("namespace must be a DNS-1123 label (lowercase letters, digits and '-', max 63)")
        return v


class GenerateIn(BaseModel):
    accept_reason: str | None = Field(default=None, max_length=2000)
    sizes: dict[str, str] | None = Field(default=None, max_length=200)  # PVC claim -> size, chosen in the review


def _load(db: Session, user: User, migration_id: uuid.UUID, perm: Perm) -> Migration:
    m = db.get(Migration, migration_id)
    if m is None:
        raise APIError(404, "not_found", "migration not found")
    load_project(db, user, m.project_id, perm)
    return m


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except quick.QuickError as exc:
        raise APIError(exc.status, exc.code, exc.message) from exc
    except msvc.MigrationError as exc:
        raise APIError(exc.status, exc.code, exc.message) from exc
    except RuntimeSourceMissing as exc:
        raise APIError(409, "runtime_source_missing", str(exc)) from exc


@router.post("/quick-migrations", status_code=201)
def start_quick(body: QuickIn, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                artifacts: ArtifactStore = Depends(get_artifacts), settings: Settings = Depends(get_settings_dep),
                user: User = Depends(require(Perm.PROJECT_CREATE))) -> dict:
    """Create a project + migration for the selected discovered containers and return the review."""
    if not has_permission(user.role, Perm.SOURCE_SERVER_DISCOVER):
        raise APIError(403, "forbidden", "missing permission source_server:discover")
    server = db.get(SourceServer, body.source_server_id)
    if server is None:
        raise APIError(404, "not_found", "source server not found")
    m = _call(quick.start, db, user, server=server, container_ids=body.container_ids, name=body.name,
              namespace=body.target_namespace, crypto=crypto, artifacts=artifacts,
              target_architecture=settings.target_architecture,
              image_registry=platform_settings(db).image_registry,
              external_access=body.external_access, load_balancer_ip=body.load_balancer_ip,
              load_balancer_port=body.load_balancer_port, layout=body.layout)
    review = _call(quick.review, db, m)
    record(db, "quick_migration.start", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"source_server": server.name, "containers": [s["container"] for s in review["services"]],
                    "namespace": body.target_namespace, "findings": len(review["findings"])})
    db.commit()
    return review


@router.get("/quick-migrations/{migration_id}")
def get_quick(migration_id: uuid.UUID, db: Session = Depends(get_db),
              user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    return _call(quick.review, db, _load(db, user, migration_id, Perm.PROJECT_READ))


@router.patch("/quick-migrations/{migration_id}/target")
def update_target(migration_id: uuid.UUID, body: TargetIn, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    """Change how the application is exposed on OpenShift (wizard step 3) before generating."""
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    _call(quick.reconfigure, db, m, user, image_registry=platform_settings(db).image_registry,
          external_access=body.external_access, load_balancer_ip=body.load_balancer_ip,
          load_balancer_port=body.load_balancer_port, layout=body.layout)
    record(db, "quick_migration.target", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details=body.model_dump())
    db.commit()
    return _call(quick.review, db, m)


@router.post("/quick-migrations/{migration_id}/generate")
def generate_quick(migration_id: uuid.UUID, body: GenerateIn, db: Session = Depends(get_db),
                   settings: Settings = Depends(get_settings_dep),
                   user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    """The confirmation: approves the environment (and accepts listed issues), then plans, renders, validates."""
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    if not has_permission(user.role, Perm.ENV_APPROVE):
        raise APIError(403, "approval_required",
                       "your role cannot confirm a migration; ask a reviewer or platform admin to open it and generate")
    try:
        result = _call(quick.generate, db, m, user, accept_reason=body.accept_reason,
                       kubeconform=_kubeconform(settings), sizes=body.sizes)
    except APIError:
        db.rollback()
        raise
    record(db, "environment.approve", user=user, project_id=m.project_id, details={
        "approved": [{"invocation_id": str(m.invocation_id), "snapshot_version": m.snapshot_version}],
        "via": "quick_migration", "accepted_findings": result["accepted_findings"], "reason": body.accept_reason})
    record(db, "quick_migration.generate", user=user, project_id=m.project_id, target_type="migration",
           target_id=m.id, details={"version": result["manifest_set"]["version"],
                                    "digest": result["manifest_set"]["digest"], "state": result["state"],
                                    "validation_passed": result["validation"]["passed"],
                                    "sizes": body.sizes or {}})
    db.commit()
    return result

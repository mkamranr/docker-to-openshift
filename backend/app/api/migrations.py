"""Migration API (spec §14, §15.7-15.8, §17): lifecycle, planner, manifest versions.

State changes happen only in app.services.migrations / app.migration.state; these endpoints
submit evidence or actions and return the resulting state.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.migration.k8s import is_label
from app.migration.plan import MigrationPlan, RegistryMapping
from app.models.entities import ComposeInvocation, ManifestSet, Migration, MigrationFinding, User
from app.services import migrations as svc
from app.services.analysis import finding_out

from .deps import APIError, get_crypto, get_settings_dep, load_project, require

router = APIRouter(tags=["migrations"])


class MigrationIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    invocation_id: uuid.UUID
    target_namespace: str
    target_cluster: str | None = Field(default=None, max_length=255)

    @field_validator("target_namespace")
    @classmethod
    def _ns(cls, v: str) -> str:
        if not is_label(v):
            raise ValueError("target_namespace must be a DNS-1123 label (lowercase alphanumerics and '-', max 63)")
        return v


class PlanCreateIn(BaseModel):
    registry_mappings: list[RegistryMapping] | None = None
    reset: bool = False


class PlanIn(BaseModel):
    plan: MigrationPlan


class CancelIn(BaseModel):
    reason: str = Field(min_length=3, max_length=2000)


class SubmitIn(BaseModel):
    comment: str | None = Field(default=None, max_length=2000)


class DecisionIn(BaseModel):
    reason: str = Field(min_length=3, max_length=2000)


def _load(db: Session, user: User, migration_id: uuid.UUID, perm: Perm) -> Migration:
    m = db.get(Migration, migration_id)
    if m is None:
        raise APIError(404, "not_found", "migration not found")
    load_project(db, user, m.project_id, perm)
    return m


def _run(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except svc.MigrationError as exc:
        raise APIError(exc.status, exc.code, exc.message) from exc


def _plan_out(m: Migration) -> dict:
    return {"revision": m.plan_revision, "plan": m.plan, "validation": svc.plan_validation(m), "state": m.state}


@router.post("/projects/{project_id}/migrations", status_code=201)
def create_migration(project_id: uuid.UUID, body: MigrationIn, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    load_project(db, user, project_id, Perm.PROJECT_WRITE)
    inv = db.get(ComposeInvocation, body.invocation_id)
    if inv is None or inv.project_id != project_id:
        raise APIError(404, "not_found", "invocation not found in this project")
    m = Migration(project_id=project_id, invocation_id=inv.id, name=body.name, state="DRAFT",
                  target_namespace=body.target_namespace, target_cluster=body.target_cluster, created_by=user.id,
                  state_history=[], plan_revision=0)
    db.add(m)
    db.flush()
    svc.refresh(db, m, user)
    record(db, "migration.create", user=user, project_id=project_id, target_type="migration", target_id=m.id,
           details={"invocation": inv.name, "namespace": body.target_namespace, "state": m.state})
    db.commit()
    return svc.migration_out(db, m)


@router.get("/projects/{project_id}/migrations")
def list_migrations(project_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    rows = db.scalars(select(Migration).where(Migration.project_id == project_id).order_by(Migration.created_at))
    return [svc.migration_out(db, m) for m in rows]


@router.get("/migrations/{migration_id}")
def get_migration(migration_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    return svc.migration_out(db, _load(db, user, migration_id, Perm.PROJECT_READ))


@router.post("/migrations/{migration_id}/refresh")
def refresh_migration(migration_id: uuid.UUID, db: Session = Depends(get_db),
                      user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    """Re-evaluate the evidence gates (state moves forward or back accordingly)."""
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    before = m.state
    svc.refresh(db, m, user)
    if m.state != before:
        record(db, "migration.state", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
               details={"from": before, "to": m.state})
    db.commit()
    return svc.migration_out(db, m)


@router.post("/migrations/{migration_id}/rebase")
def rebase_migration(migration_id: uuid.UUID, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    old = m.snapshot_version
    _run(svc.rebase, db, m, user)
    record(db, "migration.rebase", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"from_snapshot": old, "to_snapshot": m.snapshot_version})
    db.commit()
    return svc.migration_out(db, m)


@router.post("/migrations/{migration_id}/cancel")
def cancel_migration(migration_id: uuid.UUID, body: CancelIn, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    before = m.state
    _run(svc.cancel, db, m, user, body.reason)
    record(db, "migration.cancel", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"from": before, "reason": body.reason})
    db.commit()
    return svc.migration_out(db, m)


@router.get("/migrations/{migration_id}/findings")
def migration_findings(migration_id: uuid.UUID, db: Session = Depends(get_db),
                       user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    rows = list(db.scalars(select(MigrationFinding).where(MigrationFinding.invocation_id == m.invocation_id,
                                                          MigrationFinding.detected.is_(True))))
    blocking = {f.id for f in svc.blocking_findings(db, m)}
    return {"findings": [{**finding_out(f), "blocking": f.id in blocking} for f in rows],
            "blocking": len(blocking), "total": len(rows)}


@router.get("/migrations/{migration_id}/plan")
def get_plan(migration_id: uuid.UUID, db: Session = Depends(get_db),
             user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    if not m.plan:
        raise APIError(404, "no_plan", "no plan yet")
    return _plan_out(m)


@router.post("/migrations/{migration_id}/plan")
def create_plan(migration_id: uuid.UUID, body: PlanCreateIn, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    """Generate the default plan from the pinned snapshot (reset=true discards edits)."""
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    svc.refresh(db, m, user)
    _run(svc.create_default_plan, db, m, user, mappings=body.registry_mappings, reset=body.reset)
    record(db, "migration.plan.generate", user=user, project_id=m.project_id, target_type="migration",
           target_id=m.id, details={"revision": m.plan_revision, "reset": body.reset, "state": m.state})
    db.commit()
    return _plan_out(m)


@router.put("/migrations/{migration_id}/plan")
def update_plan(migration_id: uuid.UUID, body: PlanIn, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    _run(svc.save_plan, db, m, body.plan, user)
    record(db, "migration.plan.update", user=user, project_id=m.project_id, target_type="migration",
           target_id=m.id, details={"revision": m.plan_revision, "state": m.state})
    db.commit()
    return _plan_out(m)


@router.post("/migrations/{migration_id}/generate")
def generate_manifests(migration_id: uuid.UUID, db: Session = Depends(get_db),
                       user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    try:
        ms, created = svc.generate(db, m, user)
    except svc.MigrationError as exc:
        db.commit()  # keep state regressions found while checking the gates
        raise APIError(exc.status, exc.code, exc.message) from exc
    db.flush()
    record(db, "migration.generate", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"version": ms.version, "digest": ms.digest, "created": created})
    db.commit()
    return {"created": created, "manifest_set": svc.manifest_out(ms, files=False), "state": m.state}


@router.get("/migrations/{migration_id}/manifests")
def list_manifest_sets(migration_id: uuid.UUID, db: Session = Depends(get_db),
                       user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    rows = db.scalars(select(ManifestSet).where(ManifestSet.migration_id == m.id).order_by(ManifestSet.version.desc()))
    return [svc.manifest_out(ms, files=False) for ms in rows]


def _manifest_set(db: Session, m: Migration, version: int) -> ManifestSet:
    ms = db.scalar(select(ManifestSet).where(ManifestSet.migration_id == m.id, ManifestSet.version == version))
    if ms is None:
        raise APIError(404, "not_found", f"manifest set v{version} not found")
    return ms


@router.get("/migrations/{migration_id}/manifests/{version}")
def get_manifest_set(migration_id: uuid.UUID, version: int, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    return svc.manifest_out(_manifest_set(db, m, version), files=True)


@router.get("/migrations/{migration_id}/manifests/{version}/diff")
def diff_manifest_sets(migration_id: uuid.UUID, version: int, against: int = Query(ge=1),
                       db: Session = Depends(get_db), user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    old, new = _manifest_set(db, m, against), _manifest_set(db, m, version)
    return {"from": against, "to": version, "files": svc.manifest_diff(old, new)}


# ------------------------------------------------------------------ validation, approval, package
def _kubeconform(settings: Settings) -> dict | None:
    if not settings.kubeconform_path:
        return None
    return {"executable": settings.kubeconform_path, "schema_location": settings.kubeconform_schema_location,
            "kubernetes_version": settings.kubeconform_kubernetes_version}


@router.post("/migrations/{migration_id}/validate")
def validate_migration(migration_id: uuid.UUID, db: Session = Depends(get_db),
                       settings: Settings = Depends(get_settings_dep),
                       user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    """Offline schema, reference and security validation of the current manifest set."""
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    try:
        ms, report = svc.validate(db, m, user, kubeconform=_kubeconform(settings))
    except svc.MigrationError as exc:
        db.commit()  # keep state regressions found while checking the gates
        raise APIError(exc.status, exc.code, exc.message) from exc
    record(db, "migration.validate", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"version": ms.version, "digest": ms.digest, "passed": report["passed"], **report["summary"],
                    "engines": report["schema"]["engines"], "state": m.state})
    db.commit()
    return {"manifest_version": ms.version, "report": report, "state": m.state}


@router.get("/migrations/{migration_id}/manifests/{version}/validation")
def get_validation(migration_id: uuid.UUID, version: int, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    ms = _manifest_set(db, m, version)
    if ms.validation is None:
        raise APIError(404, "not_validated", f"manifest set v{version} has not been validated")
    return {"manifest_version": ms.version, "validated_at": ms.validated_at.isoformat() if ms.validated_at else None,
            "report": ms.validation}


@router.post("/migrations/{migration_id}/submit")
def submit_migration(migration_id: uuid.UUID, body: SubmitIn, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    try:
        svc.submit_for_approval(db, m, user, body.comment)
    except svc.MigrationError as exc:
        db.commit()
        raise APIError(exc.status, exc.code, exc.message) from exc
    record(db, "migration.submit", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"version": (m.approval or {}).get("manifest_version"), "digest": (m.approval or {}).get("digest")})
    db.commit()
    return svc.migration_out(db, m)


def _decide(migration_id: uuid.UUID, body: DecisionIn, db: Session, user: User, approve: bool) -> dict:
    m = _load(db, user, migration_id, Perm.MIGRATION_APPROVE)
    try:
        svc.decide(db, m, user, approve=approve, reason=body.reason)
    except svc.MigrationError as exc:
        db.commit()
        raise APIError(exc.status, exc.code, exc.message) from exc
    record(db, "migration.approve" if approve else "migration.reject", user=user, project_id=m.project_id,
           target_type="migration", target_id=m.id,
           details={"version": (m.approval or {}).get("manifest_version"), "digest": (m.approval or {}).get("digest"),
                    "reason": body.reason})
    db.commit()
    return svc.migration_out(db, m)


@router.post("/migrations/{migration_id}/approve")
def approve_migration(migration_id: uuid.UUID, body: DecisionIn, db: Session = Depends(get_db),
                      user: User = Depends(require(Perm.MIGRATION_APPROVE))) -> dict:
    """Reviewer approval of the submitted manifest digest (the submitter cannot approve)."""
    return _decide(migration_id, body, db, user, True)


@router.post("/migrations/{migration_id}/reject")
def reject_migration(migration_id: uuid.UUID, body: DecisionIn, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.MIGRATION_APPROVE))) -> dict:
    return _decide(migration_id, body, db, user, False)


@router.post("/migrations/{migration_id}/withdraw")
def withdraw_migration(migration_id: uuid.UUID, body: DecisionIn, db: Session = Depends(get_db),
                       user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    m = _load(db, user, migration_id, Perm.PROJECT_WRITE)
    _run(svc.withdraw, db, m, user, body.reason)
    record(db, "migration.withdraw", user=user, project_id=m.project_id, target_type="migration", target_id=m.id,
           details={"reason": body.reason})
    db.commit()
    return svc.migration_out(db, m)


@router.get("/migrations/{migration_id}/package")
def download_package(migration_id: uuid.UUID, version: int | None = Query(default=None, ge=1),
                     db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                     user: User = Depends(require(Perm.PROJECT_READ))) -> Response:
    """Migration package (spec §18) for a validated manifest set; placeholders only, never credentials."""
    m = _load(db, user, migration_id, Perm.PROJECT_READ)
    blob, digest, filename = _run(svc.build_migration_package, db, m, version, crypto)
    record(db, "migration.package.download", user=user, project_id=m.project_id, target_type="migration",
           target_id=m.id, details={"file": filename, "sha256": digest, "state": m.state})
    db.commit()
    return Response(blob, media_type="application/gzip", headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "X-Package-SHA256": digest,
        "Cache-Control": "no-store"})

"""Compose invocations, resolution, effective model and environment configuration."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm
from app.compose.resolver import InvocationSpec, compose_config_command
from app.compose.sourcefs import PathOutsideRootError, normalize_path
from app.core.redaction import MASK, classify
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import (
    ADMSnapshot,
    ComposeInvocation,
    EnvironmentDefinition,
    ServiceRecord,
    SourceFile,
    TargetEnvOverride,
    User,
)
from app.services.analysis import comparison_for_invocation
from app.services.compose_check import latest_check
from app.services.resolution import resolve_and_persist, scrub_plaintext
from app.services.stores import ArtifactStore, SecretStore

from .deps import APIError, get_artifacts, get_crypto, load_project, require

router = APIRouter(tags=["compose"])


# ------------------------------------------------------------------ schemas
def _norm_paths(v: list[str] | None) -> list[str] | None:
    if v is None:
        return v
    try:
        paths = [normalize_path(p) for p in v]
    except PathOutsideRootError as exc:
        raise ValueError(str(exc)) from exc
    if len(set(paths)) != len(paths):
        raise ValueError("duplicate paths")
    return paths


class OverrideIn(BaseModel):
    value: str
    sensitive: bool | None = None  # None => auto-classify


class InvocationIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    compose_files: list[str] = Field(min_length=1)
    project_directory: str | None = None
    env_files: list[str] | None = None
    profiles: list[str] = Field(default_factory=list)
    project_name: str | None = Field(default=None, max_length=200)
    overrides: dict[str, OverrideIn] = Field(default_factory=dict)

    @field_validator("compose_files", "env_files")
    @classmethod
    def _norm(cls, v: list[str] | None) -> list[str] | None:
        return _norm_paths(v)


class InvocationPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    compose_files: list[str] | None = None
    project_directory: str | None = None
    env_files: list[str] | None = None
    profiles: list[str] | None = None
    project_name: str | None = None
    overrides: dict[str, OverrideIn] | None = None

    @field_validator("compose_files", "env_files")
    @classmethod
    def _norm(cls, v: list[str] | None) -> list[str] | None:
        return _norm_paths(v)


class InvocationOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    compose_files: list[str]
    project_directory: str | None
    env_files: list[str] | None
    profiles: list[str]
    project_name: str | None
    overrides: dict[str, Any]
    approval_status: str
    equivalent_command: list[str]
    latest_snapshot_version: int | None
    source_server_id: uuid.UUID | None = None  # set for invocations discovered on a source host
    created_at: datetime
    updated_at: datetime


class TargetOverrideIn(BaseModel):
    variable_name: str = Field(min_length=1, max_length=255)
    target_kind: Literal["configmap", "secret", "existing_secret", "existing_configmap", "override", "omit"]
    value: str | None = None
    reference_name: str | None = None
    reference_key: str | None = None
    reason: str | None = Field(default=None, max_length=2000)


class ClassifyIn(BaseModel):
    is_sensitive: bool
    reason: str = Field(min_length=3, max_length=2000)


class ApproveIn(BaseModel):
    acknowledge_findings: bool = False
    reason: str | None = Field(default=None, max_length=2000)


# ------------------------------------------------------------------ helpers
def _masked_overrides(inv: ComposeInvocation) -> dict[str, Any]:
    return {k: ({"value": MASK, "sensitive": True} if "secret_ref" in v else {"value": v.get("value"), "sensitive": False})
            for k, v in (inv.overrides or {}).items()}


def _latest_snapshot(db: Session, inv_id: uuid.UUID) -> ADMSnapshot | None:
    return db.scalar(select(ADMSnapshot).where(ADMSnapshot.invocation_id == inv_id)
                     .order_by(ADMSnapshot.version.desc()).limit(1))


def _out(db: Session, inv: ComposeInvocation) -> InvocationOut:
    snap = _latest_snapshot(db, inv.id)
    spec = InvocationSpec(compose_files=inv.compose_files, project_directory=inv.project_directory,
                          env_files=inv.env_files, profiles=inv.profiles or [], project_name=inv.project_name)
    return InvocationOut(
        id=inv.id, project_id=inv.project_id, name=inv.name, compose_files=inv.compose_files,
        project_directory=inv.project_directory, env_files=inv.env_files, profiles=inv.profiles or [],
        project_name=inv.project_name, overrides=_masked_overrides(inv), approval_status=inv.approval_status,
        equivalent_command=compose_config_command(spec), latest_snapshot_version=snap.version if snap else None,
        source_server_id=inv.source_server_id, created_at=inv.created_at, updated_at=inv.updated_at,
    )


def _store_overrides(overrides: dict[str, OverrideIn], secrets: SecretStore, inv_name: str) -> dict[str, Any]:
    stored: dict[str, Any] = {}
    for name, o in overrides.items():
        sensitive = classify(name, o.value) if o.sensitive is None else o.sensitive
        stored[name] = ({"secret_ref": secrets.put(f"invocation/{inv_name}/override/{name}", o.value)}
                        if sensitive else {"value": o.value})
    return stored


def _validate_files(db: Session, project_id: uuid.UUID, compose_files: list[str]) -> None:
    current = {f.path: f for f in db.scalars(select(SourceFile).where(
        SourceFile.project_id == project_id, SourceFile.is_current.is_(True)))}
    missing = [p for p in compose_files if p not in current]
    if missing:
        raise APIError(422, "unknown_files", f"files not uploaded: {missing}")
    wrong = [p for p in compose_files if current[p].role not in ("compose", "unassigned")]
    if wrong:
        raise APIError(422, "not_compose",
                       f"files are classified as non-Compose: {wrong}")


def _load_inv(db: Session, user: User, inv_id: uuid.UUID, perm: Perm) -> ComposeInvocation:
    inv = db.get(ComposeInvocation, inv_id)
    if inv is None:
        raise APIError(404, "not_found", "invocation not found")
    load_project(db, user, inv.project_id, perm)
    return inv


def _def_row(d: EnvironmentDefinition) -> dict[str, Any]:
    return {
        "id": str(d.id),
        "service_name": d.service_name,
        "variable_name": d.variable_name,
        "scope": d.scope,
        "source_type": d.source_type,
        "source_file": d.source_file,
        "source_line": d.source_line,
        "value": MASK if d.is_sensitive and d.protected_value_reference else d.value_reference,
        "raw_value": MASK if d.is_sensitive and d.protected_value_reference else d.raw_value,
        "fingerprint": d.fingerprint,
        "is_sensitive": d.is_sensitive,
        "sensitivity_source": d.sensitivity_source,
        "is_interpolation": d.is_interpolation,
        "is_effective": d.is_effective,
        "resolution_status": d.resolution_status,
        "variable_status": d.variable_status,
        "precedence": d.precedence,
        "overridden_by_definition_id": str(d.overridden_by_definition_id) if d.overridden_by_definition_id else None,
        "references": (d.precedence_metadata or {}).get("references", []),
        "note": (d.precedence_metadata or {}).get("note"),
    }


# ---------------------------------------------------------------- endpoints
@router.post("/projects/{project_id}/compose-invocations", response_model=InvocationOut, status_code=201)
def create_invocation(project_id: uuid.UUID, body: InvocationIn, db: Session = Depends(get_db),
                      user: User = Depends(require(Perm.SOURCE_WRITE)), crypto: Crypto = Depends(get_crypto)):
    load_project(db, user, project_id, Perm.SOURCE_WRITE)
    _validate_files(db, project_id, body.compose_files)
    secrets = SecretStore(db, crypto, project_id)
    inv = ComposeInvocation(
        project_id=project_id, name=body.name, compose_files=body.compose_files,
        project_directory=body.project_directory, env_files=body.env_files, profiles=body.profiles,
        project_name=body.project_name, overrides=_store_overrides(body.overrides, secrets, body.name),
        sensitivity_overrides={},
    )
    db.add(inv)
    db.flush()
    record(db, "invocation.create", user=user, project_id=project_id, target_type="compose_invocation",
           target_id=inv.id, details={"compose_files": body.compose_files, "env_files": body.env_files,
                                      "profiles": body.profiles, "override_names": sorted(body.overrides)})
    db.commit()
    return _out(db, inv)


@router.get("/projects/{project_id}/compose-invocations", response_model=list[InvocationOut])
def list_invocations(project_id: uuid.UUID, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.PROJECT_READ))):
    load_project(db, user, project_id, Perm.PROJECT_READ)
    rows = db.scalars(select(ComposeInvocation).where(ComposeInvocation.project_id == project_id)
                      .order_by(ComposeInvocation.created_at))
    return [_out(db, i) for i in rows]


@router.patch("/compose-invocations/{invocation_id}", response_model=InvocationOut)
def patch_invocation(invocation_id: uuid.UUID, body: InvocationPatch, db: Session = Depends(get_db),
                     user: User = Depends(require(Perm.SOURCE_WRITE)), crypto: Crypto = Depends(get_crypto)):
    inv = _load_inv(db, user, invocation_id, Perm.SOURCE_WRITE)
    changes = body.model_dump(exclude_unset=True)
    if "compose_files" in changes:
        _validate_files(db, inv.project_id, changes["compose_files"])
    if body.overrides is not None:
        changes["overrides"] = _store_overrides(body.overrides, SecretStore(db, crypto, inv.project_id), inv.name)
    for k, v in changes.items():
        setattr(inv, k, v)
    inv.approval_status = "draft"  # any change invalidates a previous approval
    record(db, "invocation.update", user=user, project_id=inv.project_id, target_type="compose_invocation",
           target_id=inv.id, details={"fields": sorted(changes)})
    db.commit()
    return _out(db, inv)


@router.post("/compose-invocations/{invocation_id}/resolve")
def resolve(invocation_id: uuid.UUID, db: Session = Depends(get_db),
            user: User = Depends(require(Perm.SOURCE_WRITE)), crypto: Crypto = Depends(get_crypto),
            artifacts: ArtifactStore = Depends(get_artifacts)) -> dict:
    inv = _load_inv(db, user, invocation_id, Perm.SOURCE_WRITE)
    snap = resolve_and_persist(db, inv, crypto=crypto, artifacts=artifacts, user=user)
    inv.approval_status = "draft"
    record(db, "invocation.resolve", user=user, project_id=inv.project_id, target_type="adm_snapshot",
           target_id=snap.id, details={"version": snap.version, "finding_counts": snap.finding_counts})
    db.commit()
    adm = snap.adm
    return {
        "snapshot_id": str(snap.id),
        "version": snap.version,
        "project_name": (adm.get("invocation") or {}).get("project_name"),
        "services": sorted(adm.get("services", {})),
        "finding_counts": snap.finding_counts,
        "findings": adm.get("findings", []),
        "files_read": adm.get("files_read", []),
    }


@router.get("/compose-invocations/{invocation_id}/effective-model")
def effective_model(invocation_id: uuid.UUID, version: int | None = None, db: Session = Depends(get_db),
                    user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    """The secret-free ADM for an invocation (latest version unless ``version`` is given)."""
    inv = _load_inv(db, user, invocation_id, Perm.PROJECT_READ)
    q = select(ADMSnapshot).where(ADMSnapshot.invocation_id == inv.id)
    q = q.where(ADMSnapshot.version == version) if version else q.order_by(ADMSnapshot.version.desc()).limit(1)
    snap = db.scalar(q)
    if snap is None:
        raise APIError(404, "not_resolved", "invocation has not been resolved yet")
    return {"snapshot_id": str(snap.id), "version": snap.version, "created_at": snap.created_at.isoformat(),
            "adm": snap.adm}


ENV_VIEWS = ("by_service", "by_file", "duplicates", "overrides", "unresolved", "sensitive", "target_mappings")


@router.get("/compose-invocations/{invocation_id}/environment")
def invocation_environment(
    invocation_id: uuid.UUID,
    view: str = Query("by_service", pattern="^(" + "|".join(ENV_VIEWS) + ")$"),
    service: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.PROJECT_READ)),
) -> dict:
    """Environment Configuration views (spec §5.10). Values are masked when sensitive."""
    inv = _load_inv(db, user, invocation_id, Perm.PROJECT_READ)
    snap = _latest_snapshot(db, inv.id)
    if snap is None:
        raise APIError(404, "not_resolved", "invocation has not been resolved yet")
    q = select(EnvironmentDefinition).where(EnvironmentDefinition.snapshot_id == snap.id)
    if service:
        q = q.where(EnvironmentDefinition.service_name == service)
    defs = list(db.scalars(q.order_by(EnvironmentDefinition.service_name, EnvironmentDefinition.variable_name,
                                       EnvironmentDefinition.precedence)))
    svc_defs = [d for d in defs if d.service_name is not None]
    result: dict[str, Any] = {"view": view, "snapshot_version": snap.version, "invocation_id": str(inv.id)}

    if view == "by_service":
        grouped: dict[str, list] = defaultdict(list)
        for d in svc_defs:
            if d.is_effective or d.variable_status == "unresolved" and not any(
                x.is_effective for x in svc_defs if x.service_name == d.service_name and x.variable_name == d.variable_name
            ):
                grouped[d.service_name].append(_def_row(d))  # type: ignore[index]
        result["services"] = dict(grouped)
        result["interpolation"] = [_def_row(d) for d in defs if d.service_name is None and d.is_effective]
    elif view == "by_file":
        by_file: dict[str, list] = defaultdict(list)
        for d in defs:
            by_file[d.source_file or "(invocation override)"].append(_def_row(d))
        result["files"] = dict(by_file)
    elif view == "duplicates":
        names: dict[str, list] = defaultdict(list)
        for d in svc_defs:
            if d.is_effective:
                names[d.variable_name].append(_def_row(d))
        result["variables"] = {
            n: {"services": rows, "distinct_values": len({r["fingerprint"] or r["value"] for r in rows}),
                "classification": "informational"}
            for n, rows in names.items() if len({r["service_name"] for r in rows}) > 1
        }
    elif view == "overrides":
        per: dict[tuple, list] = defaultdict(list)
        for d in svc_defs:
            per[(d.service_name, d.variable_name)].append(d)
        result["overrides"] = [
            {"service_name": s, "variable_name": v, "definitions": [_def_row(d) for d in ds]}
            for (s, v), ds in per.items() if len(ds) > 1
        ]
    elif view == "unresolved":
        result["variables"] = [_def_row(d) for d in defs if d.variable_status in ("unresolved", "needs_review", "error")
                               and (d.is_effective or d.precedence == max(
                                   x.precedence for x in defs if x.service_name == d.service_name
                                   and x.variable_name == d.variable_name))]
    elif view == "sensitive":
        result["variables"] = [_def_row(d) for d in defs if d.is_sensitive and d.is_effective]
    else:  # target_mappings
        overrides = {(o.service_name, o.variable_name): o for o in db.scalars(
            select(TargetEnvOverride).where(TargetEnvOverride.invocation_id == inv.id))}
        mappings: dict[str, list] = defaultdict(list)
        for d in svc_defs:
            if not d.is_effective:
                continue
            o = overrides.get((d.service_name, d.variable_name))
            default_kind = "secret" if d.is_sensitive else "configmap"
            mappings[d.service_name].append({  # type: ignore[index]
                "variable_name": d.variable_name,
                "default_target": default_kind,
                "default_resource": f"{d.service_name}-{'secret' if d.is_sensitive else 'config'}",
                "target_kind": o.target_kind if o else default_kind,
                "user_override": bool(o),
                "reference_name": o.reference_name if o else None,
                "reference_key": o.reference_key if o else None,
                "value": (MASK if (o and o.protected_value_reference) else (o.value if o else None)),
                "reason": o.reason if o else None,
            })
        result["services"] = dict(mappings)
    return result


def _load_service(db: Session, user: User, service_id: uuid.UUID, perm: Perm) -> ServiceRecord:
    svc = db.get(ServiceRecord, service_id)
    if svc is None:
        raise APIError(404, "not_found", "service not found")
    load_project(db, user, svc.project_id, perm)
    return svc


@router.get("/compose-invocations/{invocation_id}/services")
def list_services(invocation_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    inv = _load_inv(db, user, invocation_id, Perm.PROJECT_READ)
    snap = _latest_snapshot(db, inv.id)
    if snap is None:
        return []
    return [{"id": str(s.id), "name": s.name, "enabled": s.enabled, "declared_image": s.declared_image,
             "has_build": s.has_build, "snapshot_version": snap.version}
            for s in db.scalars(select(ServiceRecord).where(ServiceRecord.snapshot_id == snap.id)
                                .order_by(ServiceRecord.name))]


@router.get("/services/{service_id}/environment")
def service_environment(service_id: uuid.UUID, db: Session = Depends(get_db),
                        user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    svc = _load_service(db, user, service_id, Perm.PROJECT_READ)
    defs = db.scalars(select(EnvironmentDefinition).where(EnvironmentDefinition.service_id == svc.id,
                                                          EnvironmentDefinition.is_effective.is_(True))
                      .order_by(EnvironmentDefinition.variable_name))
    return {"service": svc.name, "variables": [_def_row(d) for d in defs]}


@router.get("/services/{service_id}/environment/provenance")
def service_environment_provenance(service_id: uuid.UUID, db: Session = Depends(get_db),
                                   user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    svc = _load_service(db, user, service_id, Perm.PROJECT_READ)
    per: dict[str, list] = defaultdict(list)
    for d in db.scalars(select(EnvironmentDefinition).where(EnvironmentDefinition.service_id == svc.id)
                        .order_by(EnvironmentDefinition.variable_name, EnvironmentDefinition.precedence)):
        per[d.variable_name].append(_def_row(d))
    return {"service": svc.name, "variables": dict(per)}


@router.post("/services/{service_id}/environment/overrides", status_code=201)
def set_target_override(service_id: uuid.UUID, body: TargetOverrideIn, db: Session = Depends(get_db),
                        user: User = Depends(require(Perm.SOURCE_WRITE)), crypto: Crypto = Depends(get_crypto)) -> dict:
    """Define a target-specific mapping/value. The source snapshot is never modified."""
    svc = _load_service(db, user, service_id, Perm.SOURCE_WRITE)
    if body.target_kind in ("existing_secret", "existing_configmap") and not body.reference_name:
        raise APIError(422, "invalid_request", "reference_name is required for existing resource references")
    if body.target_kind == "omit" and not body.reason:
        raise APIError(422, "invalid_request", "a reason is required to omit a variable")
    if body.target_kind == "override" and body.value is None:
        raise APIError(422, "invalid_request", "value is required for an explicit override")
    existing = db.scalar(select(TargetEnvOverride).where(
        TargetEnvOverride.invocation_id == svc.invocation_id, TargetEnvOverride.service_name == svc.name,
        TargetEnvOverride.variable_name == body.variable_name))
    row = existing or TargetEnvOverride(project_id=svc.project_id, invocation_id=svc.invocation_id,
                                        service_name=svc.name, variable_name=body.variable_name, created_by=user.id)
    row.target_kind = body.target_kind
    row.reference_name, row.reference_key, row.reason = body.reference_name, body.reference_key, body.reason
    row.value = row.protected_value_reference = None
    sensitive = body.value is not None and (body.target_kind == "secret" or classify(body.variable_name, body.value))
    if body.value is not None:
        if sensitive:
            row.protected_value_reference = SecretStore(db, crypto, svc.project_id).put(
                f"target/{svc.name}/{body.variable_name}", body.value)
        else:
            row.value = body.value
    if not existing:
        db.add(row)
    inv = db.get(ComposeInvocation, svc.invocation_id)
    if inv:
        inv.approval_status = "draft"
    record(db, "environment.target_override", user=user, project_id=svc.project_id, target_type="service",
           target_id=svc.id, details={"variable": body.variable_name, "target_kind": body.target_kind,
                                      "value_sensitive": sensitive})
    db.commit()
    return {"service": svc.name, "variable_name": body.variable_name, "target_kind": body.target_kind,
            "value": MASK if sensitive else body.value}


@router.post("/environment-definitions/{definition_id}/classify-secret")
def classify_secret(definition_id: uuid.UUID, body: ClassifyIn, db: Session = Depends(get_db),
                    user: User = Depends(require(Perm.SECRET_CLASSIFY)), crypto: Crypto = Depends(get_crypto),
                    artifacts: ArtifactStore = Depends(get_artifacts)) -> dict:
    d = db.get(EnvironmentDefinition, definition_id)
    if d is None:
        raise APIError(404, "not_found", "definition not found")
    load_project(db, user, d.project_id, Perm.SECRET_CLASSIFY)
    inv = db.get(ComposeInvocation, d.compose_invocation_id)
    assert inv is not None
    context = f"service/{d.service_name}" if d.service_name else f"invocation/{inv.name}"
    overrides = dict(inv.sensitivity_overrides or {})
    overrides[f"{context}|{d.variable_name}"] = body.is_sensitive
    inv.sensitivity_overrides = overrides
    scrubbed = 0
    if body.is_sensitive:
        scrubbed = scrub_plaintext(db, inv, d.service_name, d.variable_name, SecretStore(db, crypto, inv.project_id))
    db.flush()
    snap = resolve_and_persist(db, inv, crypto=crypto, artifacts=artifacts, user=user)
    inv.approval_status = "draft"
    record(db, "environment.classify_secret", user=user, project_id=inv.project_id,
           target_type="environment_definition", target_id=d.id,
           details={"service": d.service_name, "variable": d.variable_name, "is_sensitive": body.is_sensitive,
                    "reason": body.reason, "scrubbed_rows": scrubbed, "new_snapshot_version": snap.version})
    db.commit()
    return {"variable_name": d.variable_name, "service_name": d.service_name, "is_sensitive": body.is_sensitive,
            "new_snapshot_version": snap.version}


BLOCKING_CODES = {"ENV_FILE_MISSING", "ENV_FILE_OUTSIDE_ROOT", "INTERP_REQUIRED", "INTERP_SYNTAX",
                  "COMPOSE_FILE_MISSING", "COMPOSE_PARSE_ERROR", "NOT_A_COMPOSE_FILE"}


def _validate_project_env(db: Session, project_id: uuid.UUID, fp_key: bytes) -> dict:
    invocations = list(db.scalars(select(ComposeInvocation).where(ComposeInvocation.project_id == project_id)))
    report = []
    for inv in invocations:
        snap = _latest_snapshot(db, inv.id)
        if snap is None:
            report.append({"invocation_id": str(inv.id), "name": inv.name, "resolved": False,
                           "blocking": [{"code": "NOT_RESOLVED", "message": "invocation has not been resolved"}],
                           "review": []})
            continue
        findings = snap.adm.get("findings", [])
        blocking = [f for f in findings if f["code"] in BLOCKING_CODES or f["severity"] == "critical"]
        review = [f for f in findings if f not in blocking and f["severity"] in ("high", "medium")]
        comparison = comparison_for_invocation(db, inv, fp_key)
        undecided = [s["service"] for s in comparison["services"] if s["enabled"] and s["baseline_required"]]
        if undecided:
            review.append({"code": "RUNTIME_BASELINE_UNDECIDED", "severity": "medium", "service": None,
                           "message": "runtime configuration differs from the declared configuration and no "
                                      f"migration baseline is selected for: {', '.join(undecided)}"})
        check = latest_check(db, inv.id, snap.version)
        if check is not None and check.status in ("differences", "partial"):
            differing = (check.report or {}).get("differing_services") or []
            unset = (check.report or {}).get("unset_in_connector_environment") or []
            review.append({
                "code": "COMPOSE_CONFIG_DIFFERS" if check.status == "differences" else "COMPOSE_CONFIG_PARTIAL",
                "severity": "medium" if check.status == "differences" else "low", "service": None,
                "message": ("`docker compose config` on the source host differs from the platform's resolution"
                            + (f" for: {', '.join(differing)}" if differing else "")
                            if check.status == "differences" else
                            "`docker compose config` matched, but these variables were unset in the connector "
                            f"environment: {', '.join(unset)}")})
        report.append({"invocation_id": str(inv.id), "name": inv.name, "resolved": True,
                       "snapshot_version": snap.version, "blocking": blocking, "review": review})
    return {"invocations": report, "valid": bool(report) and all(not r["blocking"] for r in report)}


@router.post("/projects/{project_id}/environment/validate")
def validate_environment(project_id: uuid.UUID, db: Session = Depends(get_db),
                         crypto: Crypto = Depends(get_crypto),
                         user: User = Depends(require(Perm.ENV_REVIEW))) -> dict:
    load_project(db, user, project_id, Perm.ENV_REVIEW)
    return _validate_project_env(db, project_id, crypto.fingerprint_key)


@router.post("/projects/{project_id}/environment/approve")
def approve_environment(project_id: uuid.UUID, body: ApproveIn, db: Session = Depends(get_db),
                        crypto: Crypto = Depends(get_crypto),
                        user: User = Depends(require(Perm.ENV_APPROVE))) -> dict:
    load_project(db, user, project_id, Perm.ENV_APPROVE)
    report = _validate_project_env(db, project_id, crypto.fingerprint_key)
    if not report["valid"]:
        raise APIError(status.HTTP_409_CONFLICT, "blocking_findings",
                       "environment has blocking findings; resolve them before approval")
    has_review = any(r["review"] for r in report["invocations"])
    if has_review and not (body.acknowledge_findings and body.reason):
        raise APIError(status.HTTP_409_CONFLICT, "review_required",
                       "findings require review; set acknowledge_findings and provide a reason")
    approved = []
    for r in report["invocations"]:
        inv = db.get(ComposeInvocation, uuid.UUID(r["invocation_id"]))
        assert inv is not None
        inv.approval_status = "approved"
        approved.append({"invocation_id": r["invocation_id"], "snapshot_version": r["snapshot_version"]})
    record(db, "environment.approve", user=user, project_id=project_id, details={
        "approved": approved, "acknowledged_findings": has_review, "reason": body.reason})
    db.commit()
    return {"approved": approved}


@router.get("/projects/{project_id}/environment")
def project_environment(project_id: uuid.UUID, db: Session = Depends(get_db),
                        user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    """Overview across invocations. Never merged into one project-wide dictionary."""
    load_project(db, user, project_id, Perm.PROJECT_READ)
    out = []
    for inv in db.scalars(select(ComposeInvocation).where(ComposeInvocation.project_id == project_id)):
        snap = _latest_snapshot(db, inv.id)
        counts = {}
        if snap:
            rows = db.execute(select(EnvironmentDefinition.service_name, func.count())
                              .where(EnvironmentDefinition.snapshot_id == snap.id,
                                     EnvironmentDefinition.is_effective.is_(True))
                              .group_by(EnvironmentDefinition.service_name)).all()
            counts = {(s or "(interpolation)"): c for s, c in rows}
        out.append({"invocation_id": str(inv.id), "name": inv.name, "approval_status": inv.approval_status,
                    "snapshot_version": snap.version if snap else None, "effective_variable_counts": counts})
    return {"invocations": out}

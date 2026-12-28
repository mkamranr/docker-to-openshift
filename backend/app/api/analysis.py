"""Compatibility analysis API (spec §9, §15.6)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis.rules import RULES, SEVERITIES
from app.audit.log import record
from app.auth.rbac import Perm
from app.core.config import Settings
from app.database.session import get_db
from app.models.entities import ComposeConfigCheck, ComposeInvocation, MigrationFinding, User
from app.services.compose_check import check_out
from app.core.security import Crypto
from app.services.analysis import (
    USER_STATUSES,
    NotResolvedError,
    analyze_invocation,
    comparison_for_invocation,
    finding_out,
    latest_snapshot,
    set_status,
)

from .deps import APIError, get_crypto, get_settings_dep, load_project, require

router = APIRouter(tags=["analysis"])

_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


class StatusIn(BaseModel):
    status: str = Field(pattern="^(" + "|".join(USER_STATUSES) + ")$")
    reason: str | None = Field(default=None, max_length=2000)


@router.get("/compatibility-rules")
def list_rules(_: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    return [{"rule_id": m.rule_id, "title": m.title, "category": m.category,
             "requires_approval": m.requires_approval, "auto_fix_allowed": m.auto_fix_allowed} for m in RULES.values()]


@router.post("/compose-invocations/{invocation_id}/analyze")
def analyze(invocation_id: uuid.UUID, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep),
            user: User = Depends(require(Perm.SOURCE_WRITE))) -> dict:
    inv = db.get(ComposeInvocation, invocation_id)
    if inv is None:
        raise APIError(404, "not_found", "invocation not found")
    load_project(db, user, inv.project_id, Perm.SOURCE_WRITE)
    try:
        summary = analyze_invocation(db, inv, user=user, target_architecture=settings.target_architecture)
    except NotResolvedError as exc:
        raise APIError(409, "not_resolved", str(exc)) from exc
    record(db, "analysis.run", user=user, project_id=inv.project_id, target_type="compose_invocation",
           target_id=inv.id, details=summary)
    db.commit()
    return summary


class BaselineIn(BaseModel):
    baseline: str = Field(pattern="^(declared|runtime)$")
    reason: str = Field(min_length=3, max_length=2000)


def _inv(db: Session, user: User, invocation_id: uuid.UUID, perm: Perm) -> ComposeInvocation:
    inv = db.get(ComposeInvocation, invocation_id)
    if inv is None:
        raise APIError(404, "not_found", "invocation not found")
    load_project(db, user, inv.project_id, perm)
    return inv


@router.get("/compose-invocations/{invocation_id}/runtime-comparison")
def runtime_comparison(invocation_id: uuid.UUID, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                       user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    """Declared (Compose) vs observed (docker inspect) configuration per service (spec §5.8)."""
    inv = _inv(db, user, invocation_id, Perm.PROJECT_READ)
    try:
        return comparison_for_invocation(db, inv, crypto.fingerprint_key)
    except NotResolvedError as exc:
        raise APIError(409, "not_resolved", str(exc)) from exc


@router.get("/compose-invocations/{invocation_id}/compose-config-checks")
def compose_config_checks(invocation_id: uuid.UUID, db: Session = Depends(get_db),
                          user: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    """`docker compose config` cross-check results (newest first). Run one via a `compose.config_check` job."""
    inv = _inv(db, user, invocation_id, Perm.PROJECT_READ)
    rows = db.scalars(select(ComposeConfigCheck).where(ComposeConfigCheck.invocation_id == inv.id)
                      .order_by(ComposeConfigCheck.created_at.desc()).limit(20))
    return {"available": inv.source_server_id is not None, "checks": [check_out(c) for c in rows]}


@router.put("/compose-invocations/{invocation_id}/baselines/{service}")
def set_baseline(invocation_id: uuid.UUID, service: str, body: BaselineIn, db: Session = Depends(get_db),
                 user: User = Depends(require(Perm.SOURCE_WRITE))) -> dict:
    """Select the intended migration baseline for one service. Neither side is assumed authoritative."""
    inv = _inv(db, user, invocation_id, Perm.SOURCE_WRITE)
    snap = latest_snapshot(db, inv.id)
    if snap is None:
        raise APIError(409, "not_resolved", "invocation has not been resolved yet")
    if service not in (snap.adm.get("services") or {}):
        raise APIError(404, "not_found", f"service {service!r} not found in the latest snapshot")
    entry = {"baseline": body.baseline, "reason": body.reason, "selected_by": user.username,
             "selected_at": datetime.now(timezone.utc).isoformat(), "snapshot_version": snap.version}
    inv.runtime_baselines = {**(inv.runtime_baselines or {}), service: entry}
    record(db, "runtime.baseline", user=user, project_id=inv.project_id, target_type="compose_invocation",
           target_id=inv.id, details={"service": service, **entry})
    db.commit()
    return {"service": service, **entry}


@router.get("/projects/{project_id}/compatibility-findings")
def list_findings(
    project_id: uuid.UUID,
    invocation_id: uuid.UUID | None = None,
    severity: str | None = None,
    service: str | None = None,
    rule_id: str | None = None,
    category: str | None = None,
    status: str | None = None,
    source_file: str | None = None,
    include_undetected: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.PROJECT_READ)),
) -> dict:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    q = select(MigrationFinding).where(MigrationFinding.project_id == project_id)
    for col, val in ((MigrationFinding.invocation_id, invocation_id), (MigrationFinding.severity, severity),
                     (MigrationFinding.component, service), (MigrationFinding.rule_id, rule_id),
                     (MigrationFinding.category, category), (MigrationFinding.status, status),
                     (MigrationFinding.source_file, source_file)):
        if val is not None:
            q = q.where(col == val)
    if not include_undetected:
        q = q.where(MigrationFinding.detected.is_(True))
    rows = sorted(db.scalars(q), key=lambda f: (_SEV_ORDER.get(f.severity, 9), f.component, f.rule_id))
    counts: dict[str, int] = {}
    for f in rows:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {"findings": [finding_out(f) for f in rows], "severity_counts": counts, "total": len(rows)}


@router.patch("/compatibility-findings/{finding_id}")
def update_finding(finding_id: uuid.UUID, body: StatusIn, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.ENV_REVIEW))) -> dict:
    f = db.get(MigrationFinding, finding_id)
    if f is None:
        raise APIError(404, "not_found", "finding not found")
    load_project(db, user, f.project_id, Perm.ENV_REVIEW)
    previous = f.status
    try:
        set_status(f, status=body.status, reason=body.reason, user=user)
    except ValueError as exc:
        raise APIError(422, "invalid_status", str(exc)) from exc
    record(db, "finding.status", user=user, project_id=f.project_id, target_type="migration_finding", target_id=f.id,
           details={"rule_id": f.rule_id, "component": f.component, "from": previous, "to": body.status,
                    "reason": body.reason})
    db.commit()
    return finding_out(f)

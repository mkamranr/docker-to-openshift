"""Persist compatibility analysis results with stable identities (spec §9, §15.6)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adm.schema import ApplicationModel
from app.analysis.engine import analyze, finding_fingerprint
from app.analysis.rules import RULES
from app.analysis.runtime_compare import compare_model
from app.models.entities import ADMSnapshot, ComposeInvocation, ContainerRecord, ImageRecord, MigrationFinding, User

OPEN = "open"
RESOLVED_PENDING = "resolved_pending_validation"
ACCEPTED_RISK = "accepted_risk"
NOT_APPLICABLE = "not_applicable"
FIXED = "fixed"  # only set by validation of the resulting configuration (Phase 3)
USER_STATUSES = (OPEN, RESOLVED_PENDING, ACCEPTED_RISK, NOT_APPLICABLE)


class NotResolvedError(Exception):
    pass


def latest_snapshot(db: Session, inv_id: Any) -> ADMSnapshot | None:
    return db.scalar(select(ADMSnapshot).where(ADMSnapshot.invocation_id == inv_id)
                     .order_by(ADMSnapshot.version.desc()).limit(1))


def runtime_evidence(db: Session, project_id: Any, compose_project: str | None) -> dict[str, list[dict[str, Any]]]:
    """Redacted runtime observations of project containers, keyed by Compose service."""
    if not compose_project:
        return {}
    images = {i.image_id: i.metadata_json for i in db.scalars(
        select(ImageRecord).where(ImageRecord.project_id == project_id)) if i.metadata_json}
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in db.scalars(select(ContainerRecord).where(ContainerRecord.project_id == project_id,
                                                      ContainerRecord.compose_project == compose_project)):
        if r.compose_service:
            obs = dict(r.observation or {}, name=r.name)
            if not obs.get("image") and r.image_id in images:
                obs["image"] = images[r.image_id]  # from a separate `docker image inspect` import
            out[r.compose_service].append(obs)
    return dict(out)


def model_evidence(model: ApplicationModel) -> dict[str, list[dict[str, Any]]]:
    """Runtime-origin model: each service was built from one container (Service.defined_in = container:<name>)."""
    by_name = {c.name: c for c in model.containers}
    images = {i.image_id: i.model_dump(mode="json") for i in model.images}
    out: dict[str, list[dict[str, Any]]] = {}
    for svc in model.services.values():
        for ref in svc.defined_in:
            c = by_name.get(ref.removeprefix("container:"))
            if c is not None:
                obs = c.model_dump(mode="json")
                obs["image"] = images.get(c.image_id or "")
                out[svc.name] = [obs]
    return out


def _now() -> datetime:
    return datetime.now(timezone.utc)


def analyze_invocation(db: Session, inv: ComposeInvocation, *, user: User | None,
                       target_architecture: str) -> dict[str, Any]:
    snap = latest_snapshot(db, inv.id)
    if snap is None:
        raise NotResolvedError("invocation has not been resolved yet")
    model = ApplicationModel.model_validate(snap.adm)
    compose_project = model.invocation.project_name if model.invocation else None
    evidence = (model_evidence(model) if inv.origin == "runtime"
                else runtime_evidence(db, inv.project_id, compose_project))
    hits = analyze(model, evidence, target_architecture=target_architecture)

    existing = {f.fingerprint: f for f in db.scalars(
        select(MigrationFinding).where(MigrationFinding.invocation_id == inv.id))}
    now = _now()
    seen: set[str] = set()
    created = reopened = 0
    for h in hits:
        fp = finding_fingerprint(h)
        seen.add(fp)
        meta = RULES[h.rule_id]
        row = existing.get(fp)
        if row is None:
            row = MigrationFinding(project_id=inv.project_id, invocation_id=inv.id, fingerprint=fp, status=OPEN,
                                   first_seen_at=now, history=[])
            db.add(row)
            created += 1
        elif row.status in (RESOLVED_PENDING, FIXED):
            # Claimed resolved, but the configuration still triggers the rule.
            row.history = [*(row.history or []), {"at": now.isoformat(), "from": row.status, "to": OPEN,
                                                   "user": None, "reason": "still detected by re-analysis"}]
            row.status, row.resolved_at, row.resolved_by = OPEN, None, None
            reopened += 1
        row.snapshot_id, row.snapshot_version = snap.id, snap.version
        row.rule_id, row.category, row.severity, row.component = h.rule_id, meta.category, h.severity, h.component
        row.source_file, row.source_line = h.source_file, h.source_line
        row.description, row.recommendation, row.evidence = h.description, h.recommendation, h.evidence
        row.auto_fix_allowed, row.requires_approval = meta.auto_fix_allowed, meta.requires_approval
        row.detected, row.last_seen_at = True, now
    no_longer = 0
    for fp, row in existing.items():
        if fp not in seen and row.detected:
            row.detected = False
            no_longer += 1
    inv.analyzed_snapshot_version = snap.version
    db.flush()
    counts: dict[str, int] = defaultdict(int)
    for h in hits:
        counts[h.severity] += 1
    return {"invocation_id": str(inv.id), "snapshot_version": snap.version, "compose_project": compose_project,
            "services_with_runtime_evidence": sorted(evidence), "detected": len(hits), "new": created,
            "reopened": reopened, "no_longer_detected": no_longer, "severity_counts": dict(counts)}


def comparison_for_invocation(db: Session, inv: ComposeInvocation, fp_key: bytes) -> dict[str, Any]:
    snap = latest_snapshot(db, inv.id)
    if snap is None:
        raise NotResolvedError("invocation has not been resolved yet")
    model = ApplicationModel.model_validate(snap.adm)
    project = model.invocation.project_name if model.invocation else None
    # A runtime-origin model *is* the runtime configuration: there is nothing to compare.
    evidence = {} if inv.origin == "runtime" else runtime_evidence(db, inv.project_id, project)
    result = compare_model(model, evidence, fp_key=fp_key,
                           baselines=inv.runtime_baselines or {})
    result["snapshot_version"] = snap.version
    return result


def set_status(row: MigrationFinding, *, status: str, reason: str | None, user: User) -> None:
    if status not in USER_STATUSES:
        raise ValueError(f"status must be one of {USER_STATUSES}; `fixed` is set only by validation")
    if status != OPEN and not (reason and len(reason.strip()) >= 3):
        raise ValueError("a reason (at least 3 characters) is required")
    now = _now()
    row.history = [*(row.history or []), {"at": now.isoformat(), "from": row.status, "to": status,
                                          "user": user.username, "reason": reason}]
    row.status = status
    row.resolution_reason = reason if status != OPEN else None
    row.resolved_by = user.id if status != OPEN else None
    row.resolved_at = now if status != OPEN else None


def finding_out(f: MigrationFinding) -> dict[str, Any]:
    return {
        "id": str(f.id), "invocation_id": str(f.invocation_id), "snapshot_version": f.snapshot_version,
        "rule_id": f.rule_id, "title": RULES[f.rule_id].title if f.rule_id in RULES else f.rule_id,
        "category": f.category, "severity": f.severity, "component": f.component,
        "source_reference": {"file": f.source_file, "line": f.source_line},
        "description": f.description, "recommendation": f.recommendation, "evidence": f.evidence or {},
        "auto_fix_allowed": f.auto_fix_allowed, "requires_approval": f.requires_approval,
        "status": f.status, "resolution_reason": f.resolution_reason,
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None,
        "detected": f.detected, "history": f.history or [],
        "first_seen_at": f.first_seen_at.isoformat() if f.first_seen_at else None,
        "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
    }

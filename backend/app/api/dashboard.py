"""Home dashboard: one read-only summary built from existing data (servers, containers, migrations, audit)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.auth.rbac import Perm, has_permission
from app.database.session import get_db
from app.migration import state as sm
from app.models.entities import AuditLog, ContainerRecord, Migration, MigrationFinding, Project, SourceServer, User
from app.services import migrations as msvc
from app.services.analysis import OPEN

from .deps import accessible_project_ids, require

router = APIRouter(tags=["dashboard"])

# Pipeline columns shown on the dashboard, in order; each groups some migration states.
STAGES: list[tuple[str, str, frozenset[str]]] = [
    ("analyzed", "Analyzed", frozenset(sm.FORWARD[:sm.FORWARD.index("MANIFESTS_GENERATED")])),
    ("manifests", "Manifests generated", frozenset({"MANIFESTS_GENERATED"})),
    ("validated", "Validated", frozenset({"VALIDATED", "AWAITING_APPROVAL", "APPROVED"})),
    ("deploying", "Deploying", frozenset({"IMAGE_TRANSFER", "IMAGE_VERIFIED", "DEPLOYING", "VERIFYING"})),
    ("completed", "Completed", frozenset({"COMPLETED"})),
]
READY = frozenset(sm.FORWARD[sm.FORWARD.index("VALIDATED"):])
ATTENTION = frozenset({"BLOCKED", "FAILED", "ROLLBACK_PENDING"})

# Audit actions shown as recent activity, with a readable sentence.
ACTIVITY: dict[str, str] = {
    "source_server.enroll": "connected Docker server {name}",
    "source_server.create": "added Docker server {name}",
    "source_server.delete": "removed Docker server {name}",
    "source_server.discover": "discovered containers on {name}",
    "quick_migration.start": "analyzed {name}",
    "quick_migration.target": "changed the target settings of {name}",
    "quick_migration.generate": "generated OpenShift manifests for {name}",
    "migration.create": "created migration {name}",
    "migration.generate": "generated manifests for {name}",
    "migration.validate": "validated {name}",
    "migration.submit": "submitted {name} for approval",
    "migration.approve": "approved {name}",
    "migration.cancel": "cancelled {name}",
    "migration.package.download": "exported the manifests of {name}",
    "project.create": "created project {name}",
}


def activity_text(a: AuditLog, names: dict[str, str]) -> str:
    d = a.details or {}
    name = names.get(a.target_id or "") or d.get("name") or d.get("source_server") or d.get("server") or "an item"
    return ACTIVITY.get(a.action, a.action).format(name=name)


def _health(s: SourceServer) -> str:
    if not s.enabled or s.last_test_status not in (None, "ok"):
        return "error"
    return "healthy" if s.last_test_status == "ok" or s.last_discovery_at else "unknown"


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(require(Perm.PROJECT_READ))) -> dict[str, Any]:
    ids = accessible_project_ids(db, user)  # None = every project
    see_servers = has_permission(user.role, Perm.SOURCE_SERVER_DISCOVER)

    mq = select(Migration).join(Project, Project.id == Migration.project_id).where(Project.archived_at.is_(None))
    fq = select(func.count()).select_from(MigrationFinding).where(
        MigrationFinding.status == OPEN, MigrationFinding.severity.in_(msvc.BLOCKING_SEVERITIES))
    if ids is not None:
        mq = mq.where(Migration.project_id.in_(ids))
        fq = fq.where(MigrationFinding.project_id.in_(ids))
    migrations = list(db.scalars(mq))
    blockers = db.scalar(fq) or 0

    servers: list[dict[str, Any]] = []
    discovered = 0
    if see_servers:
        per_server = dict(db.execute(select(ContainerRecord.source_server_id, func.count())
                                     .where(ContainerRecord.project_id.is_(None))
                                     .group_by(ContainerRecord.source_server_id)).all())
        discovered = sum(per_server.values())
        for s in db.scalars(select(SourceServer).order_by(SourceServer.name)):
            servers.append({
                "id": str(s.id), "name": s.name, "host": s.host, "health": _health(s),
                "last_test_status": s.last_test_status, "last_test_message": s.last_test_message,
                "last_discovery_at": s.last_discovery_at.isoformat() if s.last_discovery_at else None,
                "containers": per_server.get(s.id, 0),
            })

    pipeline = [{"key": "discovered", "label": "Discovered", "count": discovered}] + [
        {"key": key, "label": label, "count": sum(1 for m in migrations if m.state in states)}
        for key, label, states in STAGES]

    aq = select(AuditLog).where(AuditLog.result == "success", AuditLog.action.in_(list(ACTIVITY)))
    if ids is not None:
        scope = AuditLog.project_id.in_(ids)
        aq = aq.where(or_(scope, AuditLog.project_id.is_(None)) if see_servers else scope)
    entries = list(db.scalars(aq.order_by(AuditLog.timestamp.desc()).limit(8)))
    names = {str(m.id): m.name for m in migrations} | {s["id"]: s["name"] for s in servers}
    activity = [{"id": str(a.id), "at": a.timestamp.isoformat(), "user": a.username, "action": a.action,
                 "kind": a.action.split(".")[0], "text": activity_text(a, names)} for a in entries]

    recent = sorted(migrations, key=lambda m: m.updated_at or m.created_at, reverse=True)[:5]
    return {
        "stats": {
            "servers": len(servers), "servers_healthy": sum(1 for s in servers if s["health"] == "healthy"),
            "discovered_containers": discovered, "migrations": len(migrations),
            "ready": sum(1 for m in migrations if m.state in READY),
            "blockers": blockers, "attention": sum(1 for m in migrations if m.state in ATTENTION),
        },
        "pipeline": pipeline,
        "activity": activity,
        "servers": servers,
        "recent_migrations": [{"id": str(m.id), "name": m.name, "state": m.state, "project_id": str(m.project_id),
                               "namespace": m.target_namespace} for m in recent],
        "can_see_servers": see_servers,
    }

"""Projects and project audit trail."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm, Role
from app.database.session import get_db
from app.models.entities import AuditLog, Project, ProjectMember, User

from .deps import APIError, accessible_project_ids, load_project, require

router = APIRouter(tags=["projects"])


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)


class ProjectOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None


class Page(BaseModel):
    items: list
    total: int
    limit: int
    offset: int


class MemberAdd(BaseModel):
    user_id: uuid.UUID
    role: Role


def out(p: Project) -> ProjectOut:
    return ProjectOut(id=p.id, name=p.name, description=p.description, created_at=p.created_at,
                      updated_at=p.updated_at, archived_at=p.archived_at)


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectCreate, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.PROJECT_CREATE))) -> ProjectOut:
    p = Project(name=body.name, description=body.description, owner_id=user.id)
    db.add(p)
    db.flush()
    db.add(ProjectMember(project_id=p.id, user_id=user.id, role=user.role))
    record(db, "project.create", user=user, project_id=p.id, target_type="project", target_id=p.id)
    db.commit()
    return out(p)


@router.get("/projects")
def list_projects(
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.PROJECT_READ)),
    include_archived: bool = False,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    q = select(Project)
    ids = accessible_project_ids(db, user)
    if ids is not None:
        q = q.where(Project.id.in_(ids))
    if not include_archived:
        q = q.where(Project.archived_at.is_(None))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(Project.created_at.desc()).limit(limit).offset(offset)).all()
    return {"items": [out(p).model_dump(mode="json") for p in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.PROJECT_READ))) -> ProjectOut:
    return out(load_project(db, user, project_id, Perm.PROJECT_READ))


@router.patch("/projects/{project_id}", response_model=ProjectOut)
def patch_project(project_id: uuid.UUID, body: ProjectPatch, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.PROJECT_WRITE))) -> ProjectOut:
    p = load_project(db, user, project_id, Perm.PROJECT_WRITE)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(p, k, v)
    record(db, "project.update", user=user, project_id=p.id, target_type="project", target_id=p.id,
           details={"fields": sorted(changes)})
    db.commit()
    return out(p)


@router.delete("/projects/{project_id}", status_code=204)
def archive_project(project_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(require(Perm.PROJECT_WRITE))) -> None:
    """Soft delete: projects are archived, never destroyed, to retain the audit record."""
    p = load_project(db, user, project_id, Perm.PROJECT_WRITE)
    p.archived_at = datetime.now(timezone.utc)
    record(db, "project.archive", user=user, project_id=p.id, target_type="project", target_id=p.id)
    db.commit()


@router.post("/projects/{project_id}/members", status_code=201)
def add_member(project_id: uuid.UUID, body: MemberAdd, db: Session = Depends(get_db),
               user: User = Depends(require(Perm.PROJECT_WRITE))) -> dict:
    load_project(db, user, project_id, Perm.PROJECT_WRITE)
    if db.get(User, body.user_id) is None:
        raise APIError(404, "not_found", "user not found")
    existing = db.scalar(select(ProjectMember).where(ProjectMember.project_id == project_id,
                                                     ProjectMember.user_id == body.user_id))
    if existing:
        existing.role = body.role.value
    else:
        db.add(ProjectMember(project_id=project_id, user_id=body.user_id, role=body.role.value))
    record(db, "project.member.set", user=user, project_id=project_id, target_type="user",
           target_id=body.user_id, details={"role": body.role.value})
    db.commit()
    return {"project_id": str(project_id), "user_id": str(body.user_id), "role": body.role.value}


@router.get("/projects/{project_id}/audit")
def project_audit(
    project_id: uuid.UUID,
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.AUDIT_READ)),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict:
    load_project(db, user, project_id, Perm.AUDIT_READ)
    q = select(AuditLog).where(AuditLog.project_id == project_id)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(AuditLog.timestamp.desc()).limit(limit).offset(offset))
    items = [
        {"id": str(a.id), "timestamp": a.timestamp.isoformat(), "username": a.username, "action": a.action,
         "target_type": a.target_type, "target_id": a.target_id, "result": a.result,
         "correlation_id": a.correlation_id, "details": a.details}
        for a in rows
    ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}

"""Shared API dependencies: DB, auth, RBAC and project-level authorization."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.rbac import Perm, Role, has_permission
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import Project, ProjectMember, User, UserSession
from app.services.stores import ArtifactStore


class APIError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(status_code=status_code, detail={"code": code, "message": message})


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_crypto(request: Request) -> Crypto:
    return request.app.state.crypto


def get_artifacts(request: Request) -> ArtifactStore:
    return request.app.state.artifacts


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def current_user(
    db: Session = Depends(get_db),
    crypto: Crypto = Depends(get_crypto),
    authorization: str | None = Header(default=None),
) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise APIError(status.HTTP_401_UNAUTHORIZED, "unauthenticated", "missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == crypto.hash_token(token)))
    now = datetime.now(timezone.utc)
    if sess is None or sess.revoked or _aware(sess.expires_at) <= now or not sess.user.is_active:
        raise APIError(status.HTTP_401_UNAUTHORIZED, "unauthenticated", "invalid or expired session")
    return sess.user


def require(perm: Perm) -> Callable[..., User]:
    def dep(user: User = Depends(current_user)) -> User:
        if not has_permission(user.role, perm):
            raise APIError(status.HTTP_403_FORBIDDEN, "forbidden", f"missing permission {perm.value}")
        return user

    return dep


def load_project(db: Session, user: User, project_id: uuid.UUID, perm: Perm) -> Project:
    """Load a project enforcing role permission *and* project membership."""
    if not has_permission(user.role, perm):
        raise APIError(status.HTTP_403_FORBIDDEN, "forbidden", f"missing permission {perm.value}")
    project = db.get(Project, project_id)
    if project is None:
        raise APIError(status.HTTP_404_NOT_FOUND, "not_found", "project not found")
    if user.role not in (Role.PLATFORM_ADMIN.value, Role.AUDITOR.value):
        member = db.scalar(
            select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user.id)
        )
        if member is None:
            # Do not disclose existence of projects the user cannot access.
            raise APIError(status.HTTP_404_NOT_FOUND, "not_found", "project not found")
    if perm not in (Perm.PROJECT_READ, Perm.AUDIT_READ) and project.archived_at is not None:
        raise APIError(status.HTTP_409_CONFLICT, "archived", "project is archived")
    return project


def accessible_project_ids(db: Session, user: User) -> list[uuid.UUID] | None:
    """None means 'all projects'."""
    if user.role in (Role.PLATFORM_ADMIN.value, Role.AUDITOR.value):
        return None
    return list(db.scalars(select(ProjectMember.project_id).where(ProjectMember.user_id == user.id)))

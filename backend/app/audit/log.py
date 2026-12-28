"""Append-only audit recording (spec §20.4)."""

from __future__ import annotations

import uuid
from contextvars import ContextVar
from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import AuditLog, User

correlation_id_var: ContextVar[str | None] = ContextVar("correlation_id", default=None)


def record(
    db: Session,
    action: str,
    *,
    user: User | None = None,
    project_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | uuid.UUID | None = None,
    result: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id if user else None,
            username=user.username if user else None,
            project_id=project_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            result=result,
            correlation_id=correlation_id_var.get(),
            details=details or {},
        )
    )

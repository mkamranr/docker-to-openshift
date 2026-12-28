"""Platform settings set by an administrator. Currently: the image registry migrated workloads pull from.

Everyone signed in can read them (the Migrate wizard shows which registry it will use); only
`settings:admin` (platform admin) can change them. Changes are audited.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm
from app.database.session import get_db
from app.models.entities import PlatformSettings, User

from .deps import require

router = APIRouter(tags=["settings"])

INTERNAL_REGISTRY = "image-registry.openshift-image-registry.svc:5000"
_PREFIX = re.compile(r"[a-z0-9][a-z0-9.\-]*(:\d+)?(/([a-z0-9._\-]+|\{namespace\}))*")


def valid_registry(value: str) -> str:
    v = value.strip().rstrip("/")
    if v not in ("internal", "source") and not _PREFIX.fullmatch(v):
        raise ValueError("registry must be `internal`, `source` or a prefix such as mirror.local:5000/apps "
                         "(`{namespace}` is replaced by the target namespace)")
    return v


def settings_row(db: Session) -> PlatformSettings:
    row = db.get(PlatformSettings, 1)
    if row is None:
        row = PlatformSettings(id=1, image_registry="internal")
        db.add(row)
        db.flush()
    return row


def describe(registry: str) -> dict:
    if registry == "internal":
        label, pattern = "OpenShift internal registry", f"{INTERNAL_REGISTRY}/{{namespace}}/<name>:<tag>"
    elif registry == "source":
        label, pattern = "Docker image references unchanged", "<image as on the Docker host>"
    else:
        label, pattern = "Registry prefix", f"{registry}/<name>:<tag>"
    return {"image_registry": registry, "label": label, "pattern": pattern}


def _out(row: PlatformSettings) -> dict:
    return {**describe(row.image_registry), "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "updated_by": row.updated_by}


class SettingsPatch(BaseModel):
    image_registry: str = Field(min_length=1, max_length=300)

    @field_validator("image_registry")
    @classmethod
    def _registry(cls, v: str) -> str:
        return valid_registry(v)


@router.get("/settings")
def get_settings(db: Session = Depends(get_db), _: User = Depends(require(Perm.PROJECT_READ))) -> dict:
    out = _out(settings_row(db))
    db.commit()
    return out


@router.patch("/admin/settings")
def patch_settings(body: SettingsPatch, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.SETTINGS_ADMIN))) -> dict:
    row = settings_row(db)
    before = row.image_registry
    row.image_registry = body.image_registry
    row.updated_by = user.username
    record(db, "settings.update", user=user, details={"image_registry": {"from": before, "to": body.image_registry}})
    db.commit()
    return _out(row)

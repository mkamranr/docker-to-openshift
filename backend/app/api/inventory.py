"""Standalone container / image inspection import and image inventory (spec §2.1B, §8.1)."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, File, Form, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adm.runtime import InspectFormatError, parse_container_inspect, parse_image_inspect
from app.audit.log import record
from app.auth.rbac import Perm
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import ContainerRecord, ImageRecord, User
from app.services.stores import SecretStore

from .deps import APIError, get_crypto, get_settings_dep, load_project, require

router = APIRouter(tags=["inventory"])


@router.post("/projects/{project_id}/inspect-import", status_code=201)
async def import_inspect(
    project_id: uuid.UUID,
    file: UploadFile = File(...),
    kind: str = Form(..., pattern="^(container|image)$"),
    source_host: str | None = Form(default=None, max_length=255),
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.SOURCE_WRITE)),
    crypto: Crypto = Depends(get_crypto),
    settings: Settings = Depends(get_settings_dep),
) -> dict:
    """Import uploaded ``docker inspect`` (container) or ``docker image inspect`` JSON.

    Sensitive environment values are redacted immediately; plaintext is only kept
    encrypted in the secret store.
    """
    load_project(db, user, project_id, Perm.SOURCE_WRITE)
    raw = await file.read(settings.max_upload_bytes + 1)
    if len(raw) > settings.max_upload_bytes:
        raise APIError(status.HTTP_400_BAD_REQUEST, "upload_rejected", "file exceeds size limit")
    try:
        data = json.loads(raw)
        if kind == "container":
            observations = parse_container_inspect(
                data, fingerprint_key=crypto.fingerprint_key, source_host=source_host,
                secret_sink=SecretStore(db, crypto, project_id),
            )
        else:
            images = parse_image_inspect(data, source_location=source_host)
    except (ValueError, InspectFormatError) as exc:
        db.rollback()
        raise APIError(status.HTTP_400_BAD_REQUEST, "invalid_inspect", f"invalid inspect JSON: {exc}") from exc

    created: list[str] = []
    if kind == "container":
        for o in observations:
            row = ContainerRecord(
                project_id=project_id, container_id=o.container_id, name=o.name, state=o.state,
                image_reference=o.image_reference, image_id=o.image_id, compose_project=o.compose_project,
                compose_service=o.compose_service, observation=o.model_dump(mode="json"),
            )
            db.add(row)
            db.flush()
            created.append(str(row.id))
    else:
        for im in images:
            existing = db.scalar(select(ImageRecord).where(ImageRecord.project_id == project_id,
                                                           ImageRecord.image_id == im.image_id))
            row = existing or ImageRecord(project_id=project_id, image_id=im.image_id)
            row.repo_tags, row.repo_digests = im.repo_tags, im.repo_digests
            row.os, row.architecture, row.variant, row.size = im.os, im.architecture, im.variant, im.size
            row.source_location = im.source_location
            row.metadata_json = im.model_dump(mode="json")
            if not existing:
                db.add(row)
            db.flush()
            created.append(str(row.id))
    record(db, f"inventory.import_{kind}", user=user, project_id=project_id,
           details={"count": len(created), "source_host": source_host})
    db.commit()
    return {"kind": kind, "created": created}


@router.get("/projects/{project_id}/containers")
def list_containers(project_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    rows = db.scalars(select(ContainerRecord).where(ContainerRecord.project_id == project_id)
                      .order_by(ContainerRecord.name))
    return [{"id": str(r.id), "container_id": r.container_id, "name": r.name, "state": r.state,
             "image_reference": r.image_reference, "image_id": r.image_id, "compose_project": r.compose_project,
             "compose_service": r.compose_service, "observed_at": r.observed_at.isoformat(),
             "observation": r.observation} for r in rows]


@router.get("/projects/{project_id}/images")
def list_images(project_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    rows = db.scalars(select(ImageRecord).where(ImageRecord.project_id == project_id).order_by(ImageRecord.created_at))
    return [{"id": str(r.id), "image_id": r.image_id, "repo_tags": r.repo_tags, "repo_digests": r.repo_digests,
             "os": r.os, "architecture": r.architecture, "variant": r.variant, "size": r.size,
             "archive_sha256": r.archive_sha256, "source_location": r.source_location,
             "transfer_status": r.transfer_status, "verification_status": r.verification_status} for r in rows]

"""Source file upload, listing, classification and masked viewing."""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, File, Form, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm
from app.core.config import Settings
from app.core.redaction import MASK, classify, redact_url_credentials
from app.database.session import get_db
from app.models.entities import SourceFile, User
from app.services.stores import ArtifactStore
from app.services.uploads import IncomingFile, UploadRejected, expand_upload, store_files

from .deps import APIError, get_artifacts, get_settings_dep, load_project, require

router = APIRouter(tags=["sources"])

ROLES = ("compose", "env", "inspect", "other", "unassigned")


class SourceFileOut(BaseModel):
    id: uuid.UUID
    path: str
    version: int
    is_current: bool
    sha256: str
    size: int
    role: str
    suggested_role: str | None
    logical_name: str | None
    origin: str
    created_at: datetime


class SourceFilePatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(compose|env|inspect|other|unassigned)$")
    logical_name: str | None = Field(default=None, max_length=200)


def out(f: SourceFile) -> SourceFileOut:
    return SourceFileOut(
        id=f.id, path=f.path, version=f.version, is_current=f.is_current, sha256=f.sha256, size=f.size,
        role=f.role, suggested_role=f.suggested_role, logical_name=f.logical_name, origin=f.origin,
        created_at=f.created_at,
    )


@router.post("/projects/{project_id}/sources/upload", status_code=201)
async def upload_sources(
    project_id: uuid.UUID,
    files: list[UploadFile] = File(...),
    paths: list[str] | None = Form(default=None, description="Relative path for each file, in order"),
    extract_archives: bool = Form(default=True),
    accept_suggested_roles: bool = Form(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(require(Perm.SOURCE_WRITE)),
    settings: Settings = Depends(get_settings_dep),
    artifacts: ArtifactStore = Depends(get_artifacts),
) -> dict:
    """Upload one or more files and/or archives, preserving relative directory structure.

    ``paths`` lets browsers send directory-relative names (webkitRelativePath).
    """
    load_project(db, user, project_id, Perm.SOURCE_WRITE)
    if paths is not None and len(paths) != len(files):
        raise APIError(422, "invalid_request", "paths must match files")
    incoming: list[IncomingFile] = []
    total = 0
    try:
        for i, uf in enumerate(files):
            data = await uf.read(settings.max_upload_bytes + 1)
            total += len(data)
            if len(data) > settings.max_upload_bytes or total > settings.max_upload_bytes:
                raise UploadRejected("upload exceeds the configured size limit")
            name = paths[i] if paths else (uf.filename or f"upload-{i}")
            incoming.extend(
                expand_upload(name, data, extract_archives=extract_archives,
                              max_bytes=settings.max_upload_bytes, max_members=settings.max_archive_members)
            )
        created, unchanged = store_files(db, project_id=project_id, files=incoming, artifacts=artifacts,
                                         user=user, origin="upload")
    except UploadRejected as exc:
        db.rollback()
        record(db, "source.upload", user=user, project_id=project_id, result="rejected", details={"reason": str(exc)})
        db.commit()
        raise APIError(status.HTTP_400_BAD_REQUEST, "upload_rejected", str(exc)) from exc
    if accept_suggested_roles:
        for row in created:
            if row.role == "unassigned" and row.suggested_role:
                row.role = row.suggested_role
    record(db, "source.upload", user=user, project_id=project_id,
           details={"created": [f"{r.path}@v{r.version}" for r in created], "unchanged": unchanged})
    db.commit()
    return {"created": [out(r).model_dump(mode="json") for r in created], "unchanged": unchanged}


@router.get("/projects/{project_id}/source-files", response_model=list[SourceFileOut])
def list_source_files(project_id: uuid.UUID, include_history: bool = False, role: str | None = None,
                      db: Session = Depends(get_db), user: User = Depends(require(Perm.PROJECT_READ))):
    load_project(db, user, project_id, Perm.PROJECT_READ)
    q = select(SourceFile).where(SourceFile.project_id == project_id)
    if not include_history:
        q = q.where(SourceFile.is_current.is_(True))
    if role:
        q = q.where(SourceFile.role == role)
    return [out(f) for f in db.scalars(q.order_by(SourceFile.path, SourceFile.version))]


@router.get("/projects/{project_id}/compose-files", response_model=list[SourceFileOut])
def list_compose_files(project_id: uuid.UUID, db: Session = Depends(get_db),
                       user: User = Depends(require(Perm.PROJECT_READ))):
    return list_source_files(project_id, False, "compose", db, user)


def _load_file(db: Session, user: User, file_id: uuid.UUID, perm: Perm) -> SourceFile:
    f = db.get(SourceFile, file_id)
    if f is None:
        raise APIError(404, "not_found", "source file not found")
    load_project(db, user, f.project_id, perm)
    return f


@router.patch("/source-files/{file_id}", response_model=SourceFileOut)
def patch_source_file(file_id: uuid.UUID, body: SourceFilePatch, db: Session = Depends(get_db),
                      user: User = Depends(require(Perm.SOURCE_WRITE))):
    f = _load_file(db, user, file_id, Perm.SOURCE_WRITE)
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        setattr(f, k, v)
    record(db, "source.classify", user=user, project_id=f.project_id, target_type="source_file", target_id=f.id,
           details=changes)
    db.commit()
    return out(f)


_KV_RE = re.compile(r"^(\s*-?\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.\-]*)(\s*[=:]\s*)(.+?)\s*$")


def mask_source_text(text: str) -> str:
    """Mask likely secret values in .env / YAML text for display."""
    out_lines = []
    for line in text.splitlines():
        m = _KV_RE.match(line)
        if m and not m.group(4).startswith(("|", ">", "#")) and classify(m.group(2), m.group(4).strip("'\"")):
            line = f"{m.group(1)}{m.group(2)}{m.group(3)}{MASK}"
        out_lines.append(redact_url_credentials(line))
    return "\n".join(out_lines)


@router.get("/source-files/{file_id}/content")
def get_source_file_content(file_id: uuid.UUID, db: Session = Depends(get_db),
                            user: User = Depends(require(Perm.PROJECT_READ)),
                            artifacts: ArtifactStore = Depends(get_artifacts)) -> dict:
    """File content with likely secrets masked. Plaintext download is intentionally not offered."""
    f = _load_file(db, user, file_id, Perm.PROJECT_READ)
    data = artifacts.get(f.sha256)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"path": f.path, "binary": True, "size": f.size, "content": None, "masked": True}
    return {"path": f.path, "binary": False, "size": f.size, "content": mask_source_text(text), "masked": True}

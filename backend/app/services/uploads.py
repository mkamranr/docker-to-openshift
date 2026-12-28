"""Safe ingestion of uploaded files and archives (spec §7.1).

* Paths are normalized; absolute paths and ``..`` traversal are rejected.
* Archive members that are links, devices or FIFOs are rejected.
* Total uncompressed size and member count are bounded (zip-bomb defence).
* File roles are only *suggested*; nothing is auto-included in an invocation.
"""

from __future__ import annotations

import hashlib
import io
import json
import posixpath
import tarfile
import uuid
import zipfile
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.compose.sourcefs import PathOutsideRootError, normalize_path
from app.compose.yaml_loader import ComposeYAMLError, load_compose_yaml, looks_like_compose
from app.models.entities import SourceFile, User

from .stores import ArtifactStore


class UploadRejected(ValueError):
    pass


@dataclass
class IncomingFile:
    path: str
    data: bytes


ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")


def _safe_member_path(name: str, prefix: str) -> str:
    if name.startswith("/") or name.startswith("\\") or (len(name) > 1 and name[1] == ":"):
        raise UploadRejected(f"archive member has an absolute path: {name!r}")
    try:
        p = normalize_path(posixpath.join(prefix, name) if prefix else name)
    except PathOutsideRootError as exc:
        raise UploadRejected(str(exc)) from exc
    if not p:
        raise UploadRejected(f"invalid archive member: {name!r}")
    return p


def expand_upload(
    filename: str, data: bytes, *, extract_archives: bool, max_bytes: int, max_members: int, prefix: str = ""
) -> list[IncomingFile]:
    lower = filename.lower()
    if extract_archives and lower.endswith(ARCHIVE_SUFFIXES):
        return _extract_archive(lower, data, max_bytes=max_bytes, max_members=max_members, prefix=prefix)
    if len(data) > max_bytes:
        raise UploadRejected(f"{filename!r} exceeds the upload size limit")
    return [IncomingFile(_safe_member_path(filename, prefix), data)]


def _extract_archive(lower: str, data: bytes, *, max_bytes: int, max_members: int, prefix: str) -> list[IncomingFile]:
    out: list[IncomingFile] = []
    total = 0
    if lower.endswith(".zip"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise UploadRejected("invalid zip archive") from exc
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > max_members:
            raise UploadRejected("archive has too many members")
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if mode and mode != 0o100000:  # not a regular file (e.g. symlink)
                raise UploadRejected(f"archive member {info.filename!r} is not a regular file")
            total += info.file_size
            if total > max_bytes:
                raise UploadRejected("archive exceeds the uncompressed size limit")
            path = _safe_member_path(info.filename, prefix)
            with zf.open(info) as fh:
                content = fh.read(info.file_size + 1)
            if len(content) != info.file_size:
                raise UploadRejected(f"archive member {info.filename!r} size mismatch")
            out.append(IncomingFile(path, content))
        return out
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise UploadRejected("invalid tar archive") from exc
    members = [m for m in tf.getmembers() if not m.isdir()]
    if len(members) > max_members:
        raise UploadRejected("archive has too many members")
    for m in members:
        if not m.isfile():
            raise UploadRejected(f"archive member {m.name!r} is not a regular file")
        total += m.size
        if total > max_bytes:
            raise UploadRejected("archive exceeds the uncompressed size limit")
        path = _safe_member_path(m.name, prefix)
        fh = tf.extractfile(m)
        if fh is None:
            raise UploadRejected(f"cannot read archive member {m.name!r}")
        out.append(IncomingFile(path, fh.read()))
    return out


def suggest_role(path: str, data: bytes) -> str:
    base = posixpath.basename(path).lower()
    if base == ".env" or base.startswith(".env.") or base.endswith(".env"):
        return "env"
    if base.endswith((".yml", ".yaml")):
        try:
            return "compose" if looks_like_compose(load_compose_yaml(data.decode("utf-8-sig"))) else "other"
        except (ComposeYAMLError, UnicodeDecodeError):
            return "other"
    if base.endswith(".json"):
        try:
            doc = json.loads(data)
            first = doc[0] if isinstance(doc, list) and doc else doc
            if isinstance(first, dict) and "Id" in first and ("Config" in first or "RepoTags" in first):
                return "inspect"
        except (ValueError, UnicodeDecodeError):
            pass
    return "other"


def store_files(
    db: Session,
    *,
    project_id: uuid.UUID,
    files: list[IncomingFile],
    artifacts: ArtifactStore,
    user: User | None,
    origin: str,
    origin_detail: str | None = None,
) -> tuple[list[SourceFile], list[str]]:
    """Persist files as new versions. Returns (created rows, unchanged paths)."""
    seen: set[str] = set()
    created: list[SourceFile] = []
    unchanged: list[str] = []
    for f in files:
        if f.path in seen:
            raise UploadRejected(f"duplicate path in upload: {f.path!r}")
        seen.add(f.path)
        digest = hashlib.sha256(f.data).hexdigest()
        current = db.scalar(
            select(SourceFile).where(
                SourceFile.project_id == project_id, SourceFile.path == f.path, SourceFile.is_current.is_(True)
            )
        )
        if current is not None and current.sha256 == digest:
            unchanged.append(f.path)
            continue
        artifacts.put(f.data)
        version = 1
        role = "unassigned"
        logical_name = None
        if current is not None:
            current.is_current = False
            version = current.version + 1
            role, logical_name = current.role, current.logical_name  # keep user's classification
        row = SourceFile(
            project_id=project_id, path=f.path, version=version, is_current=True, sha256=digest, size=len(f.data),
            role=role, suggested_role=suggest_role(f.path, f.data), logical_name=logical_name,
            origin=origin, origin_detail=origin_detail, uploaded_by=user.id if user else None,
        )
        db.add(row)
        created.append(row)
    db.flush()
    return created, unchanged

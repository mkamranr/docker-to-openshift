"""Docker source servers, live discovery and container groups (spec §7A, §15.2, §17)."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm, has_permission
from app.connectors.docker_source import SourceError, normalize_roots
from app.connectors.ssh import SSHError, load_private_key
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import (
    ContainerGroup, ContainerRecord, SecretValue, ServerEnrollment, SourceServer, User,
)
from app.services.discovery import (
    compose_projects,
    container_summary,
    discover_compose_for_group,
    image_comparison,
    run_discovery,
)
from app.services.stores import ArtifactStore, SecretStore

from .deps import APIError, get_artifacts, get_crypto, get_settings_dep, load_project, require

router = APIRouter(tags=["source-servers"])

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9.\-:]*[A-Za-z0-9])?$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.\-]{0,31}$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
NS_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
NO_LABEL = "(no compose label)"


# --------------------------------------------------------------- validators
def _check_host(v: str | None) -> str | None:
    if v is not None and not HOST_RE.match(v):
        raise ValueError("invalid host")
    return v


def _check_user(v: str | None) -> str | None:
    if v is not None and not USER_RE.match(v):
        raise ValueError("invalid username")
    return v


def _check_fp(v: str | None) -> str | None:
    if v is not None and not FP_RE.match(v):
        raise ValueError("fingerprint must look like SHA256:<43 base64 chars>")
    return v


def _check_roots(v: list[str] | None) -> list[str] | None:
    if v is None:
        return v
    roots = normalize_roots(v)
    if "/" in roots:
        raise ValueError("the filesystem root '/' cannot be an allowed root")
    return roots


def _check_ns(v: str | None) -> str | None:
    if v is not None and not NS_RE.match(v):
        raise ValueError("namespace must be a DNS-1123 label (lowercase alphanumerics and '-', max 63)")
    return v


class ServerIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    host: str
    port: int = Field(default=22, ge=1, le=65535)
    username: str
    private_key: str = Field(min_length=20, max_length=20000)
    private_key_passphrase: str | None = Field(default=None, max_length=1024)
    host_key_fingerprint: str | None = None
    allowed_roots: list[str] = Field(default_factory=list)
    use_sudo: bool = False

    _v_host = field_validator("host")(_check_host)
    _v_user = field_validator("username")(_check_user)
    _v_fp = field_validator("host_key_fingerprint")(_check_fp)
    _v_roots = field_validator("allowed_roots")(_check_roots)


class ServerPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = None
    private_key: str | None = Field(default=None, min_length=20, max_length=20000)
    private_key_passphrase: str | None = None
    host_key_fingerprint: str | None = None
    allowed_roots: list[str] | None = None
    use_sudo: bool | None = None
    enabled: bool | None = None

    _v_host = field_validator("host")(_check_host)
    _v_user = field_validator("username")(_check_user)
    _v_fp = field_validator("host_key_fingerprint")(_check_fp)
    _v_roots = field_validator("allowed_roots")(_check_roots)


class DiscoverIn(BaseModel):
    include_stopped: bool = False


class AddContainersIn(BaseModel):
    source_server_id: uuid.UUID
    container_ids: list[uuid.UUID] = Field(min_length=1)


class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    container_ids: list[uuid.UUID] = Field(min_length=1)
    target_cluster: str | None = Field(default=None, max_length=255)
    target_namespace: str | None = None
    confirm_mixed_projects: bool = False
    notes: str | None = Field(default=None, max_length=5000)

    _v_ns = field_validator("target_namespace")(_check_ns)


class GroupPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    container_ids: list[uuid.UUID] | None = None
    target_cluster: str | None = Field(default=None, max_length=255)
    target_namespace: str | None = None
    confirm_mixed_projects: bool = False
    notes: str | None = Field(default=None, max_length=5000)

    _v_ns = field_validator("target_namespace")(_check_ns)


# ------------------------------------------------------------------ helpers
def server_out(s: SourceServer) -> dict[str, Any]:
    return {
        "id": str(s.id), "name": s.name, "host": s.host, "port": s.port, "username": s.username,
        "has_credential": bool(s.auth_secret_ref), "host_key_fingerprint": s.host_key_fingerprint,
        "allowed_roots": s.allowed_roots or [], "use_sudo": s.use_sudo, "enabled": s.enabled,
        "last_test_status": s.last_test_status, "last_test_message": s.last_test_message,
        "last_discovery_at": s.last_discovery_at.isoformat() if s.last_discovery_at else None,
    }


def _store_credential(db: Session, crypto: Crypto, name: str, key: str, passphrase: str | None) -> str:
    try:
        load_private_key(key, passphrase)
    except ValueError as exc:
        raise APIError(422, "invalid_private_key", str(exc)) from exc
    return SecretStore(db, crypto, None).put(f"source_server/{name}/ssh_key",
                                             json.dumps({"private_key": key, "passphrase": passphrase}))


def _load_server(db: Session, server_id: uuid.UUID) -> SourceServer:
    s = db.get(SourceServer, server_id)
    if s is None:
        raise APIError(404, "not_found", "source server not found")
    return s


def _connector(request: Request, db: Session, server: SourceServer, crypto: Crypto, settings: Settings):
    if not server.enabled:
        raise APIError(409, "disabled", "source server is disabled")
    return request.app.state.connector_factory(server, SecretStore(db, crypto, None), settings)


def _source_failure(exc: Exception) -> APIError:
    return APIError(status.HTTP_502_BAD_GATEWAY, getattr(exc, "code", "source_error"), str(exc))


# ---------------------------------------------------------- source servers
@router.get("/source-servers")
def list_servers(db: Session = Depends(get_db), _: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER))) -> list[dict]:
    return [server_out(s) for s in db.scalars(select(SourceServer).order_by(SourceServer.name))]


@router.post("/source-servers", status_code=201)
def create_server(body: ServerIn, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
                  user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    if db.scalar(select(SourceServer).where(SourceServer.name == body.name)):
        raise APIError(409, "conflict", "a source server with this name exists")
    s = SourceServer(name=body.name, host=body.host, port=body.port, username=body.username,
                     host_key_fingerprint=body.host_key_fingerprint, allowed_roots=body.allowed_roots,
                     use_sudo=body.use_sudo, enabled=True,
                     auth_secret_ref=_store_credential(db, crypto, body.name, body.private_key,
                                                       body.private_key_passphrase))
    db.add(s)
    db.flush()
    record(db, "source_server.create", user=user, target_type="source_server", target_id=s.id,
           details={"host": s.host, "port": s.port, "username": s.username, "allowed_roots": s.allowed_roots,
                    "host_key_fingerprint": s.host_key_fingerprint, "use_sudo": s.use_sudo})
    db.commit()
    return server_out(s)


@router.patch("/source-servers/{server_id}")
def patch_server(server_id: uuid.UUID, body: ServerPatch, db: Session = Depends(get_db),
                 crypto: Crypto = Depends(get_crypto), user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    s = _load_server(db, server_id)
    changes = body.model_dump(exclude_unset=True)
    key = changes.pop("private_key", None)
    passphrase = changes.pop("private_key_passphrase", None)
    if key:
        s.auth_secret_ref = _store_credential(db, crypto, s.name, key, passphrase)
    for k, v in changes.items():
        setattr(s, k, v)
    if {"host", "port", "host_key_fingerprint"} & set(changes):
        s.last_test_status, s.last_test_message = None, None
    details: dict[str, Any] = {"fields": sorted(changes) + (["private_key"] if key else [])}
    if "host_key_fingerprint" in changes:
        details["host_key_fingerprint"] = changes["host_key_fingerprint"]
    record(db, "source_server.update", user=user, target_type="source_server", target_id=s.id, details=details)
    db.commit()
    return server_out(s)


@router.delete("/source-servers/{server_id}")
def delete_server(server_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    """Remove a server and its stored SSH key. Discovered history keeps working (references become empty)."""
    s = _load_server(db, server_id)
    if s.auth_secret_ref:
        secret = db.get(SecretValue, uuid.UUID(s.auth_secret_ref))
        if secret is not None:
            db.delete(secret)
    for e in db.scalars(select(ServerEnrollment).where(ServerEnrollment.server_id == s.id)):
        e.server_id = None
    record(db, "source_server.delete", user=user, target_type="source_server", target_id=s.id,
           details={"name": s.name, "host": s.host, "username": s.username})
    username = s.username
    db.delete(s)
    db.commit()
    return {"status": "deleted",
            "cleanup_command": f"sudo userdel -r {username}",
            "note": f"To also remove the account from the server itself, run this there: sudo userdel -r {username}"}


@router.post("/source-servers/{server_id}/host-key-scan")
def host_key_scan(server_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  settings: Settings = Depends(get_settings_dep),
                  user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    """Report the key the host presents. It is NOT trusted until an admin registers it via PATCH."""
    s = _load_server(db, server_id)
    try:
        key_type, fp = request.app.state.host_key_scanner(s.host, s.port, settings.ssh_connect_timeout_seconds)
    except SSHError as exc:
        raise _source_failure(exc) from exc
    record(db, "source_server.host_key_scan", user=user, target_type="source_server", target_id=s.id,
           details={"presented": fp})
    db.commit()
    return {"key_type": key_type, "presented_fingerprint": fp, "registered_fingerprint": s.host_key_fingerprint,
            "matches_registered": fp == s.host_key_fingerprint,
            "note": "Verify this fingerprint out-of-band before registering it."}


@router.post("/source-servers/{server_id}/test")
def test_server(server_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                crypto: Crypto = Depends(get_crypto), settings: Settings = Depends(get_settings_dep),
                user: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER))) -> dict:
    s = _load_server(db, server_id)
    result: dict[str, Any]
    try:
        with _connector(request, db, s, crypto, settings) as conn:
            version = conn.docker_version()
        server_part = version.get("Server")
        server_v = server_part.get("Version") if isinstance(server_part, dict) else None
        s.last_test_status, s.last_test_message = "ok", f"Docker server {server_v or 'unknown version'}"
        result = {"status": "ok", "docker_server_version": server_v}
    except (SSHError, SourceError, ValueError) as exc:
        s.last_test_status, s.last_test_message = "failed", f"{getattr(exc, 'code', 'error')}: {exc}"
        result = {"status": "failed", "code": getattr(exc, "code", "error"), "message": str(exc)}
    record(db, "source_server.test", user=user, target_type="source_server", target_id=s.id,
           result="success" if result["status"] == "ok" else "failure", details=result)
    db.commit()
    return result


@router.post("/source-servers/{server_id}/discover")
def discover(server_id: uuid.UUID, request: Request, body: DiscoverIn | None = None, db: Session = Depends(get_db),
             crypto: Crypto = Depends(get_crypto), settings: Settings = Depends(get_settings_dep),
             user: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER))) -> dict:
    """Read-only container discovery. Running containers by default."""
    s = _load_server(db, server_id)
    include_stopped = bool(body and body.include_stopped)
    try:
        with _connector(request, db, s, crypto, settings) as conn:
            summary = run_discovery(db, s, conn, crypto, include_stopped=include_stopped)
    except (SSHError, SourceError, ValueError) as exc:
        db.rollback()
        record(db, "source_server.discover", user=user, target_type="source_server", target_id=s.id,
               result="failure", details={"code": getattr(exc, "code", "error"), "message": str(exc)})
        db.commit()
        raise _source_failure(exc) from exc
    record(db, "source_server.discover", user=user, target_type="source_server", target_id=s.id, details=summary)
    db.commit()
    return summary


@router.get("/source-servers/{server_id}/containers")
def server_containers(
    server_id: uuid.UUID,
    compose_project: str | None = None,
    service: str | None = None,
    image: str | None = None,
    state: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    db: Session = Depends(get_db),
    _: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER)),
) -> list[dict]:
    _load_server(db, server_id)
    query = select(ContainerRecord).where(ContainerRecord.source_server_id == server_id,
                                          ContainerRecord.project_id.is_(None))
    if compose_project:
        query = query.where(ContainerRecord.compose_project == compose_project)
    if service:
        query = query.where(ContainerRecord.compose_service == service)
    if state:
        query = query.where(ContainerRecord.state == state)
    if image:
        query = query.where(ContainerRecord.image_reference.contains(image))
    if q:
        query = query.where(ContainerRecord.name.contains(q))
    return [container_summary(r) for r in db.scalars(query.order_by(ContainerRecord.compose_project,
                                                                    ContainerRecord.name))]


@router.get("/source-servers/{server_id}/compose-projects")
def server_compose_projects(server_id: uuid.UUID, db: Session = Depends(get_db),
                            _: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER))) -> list[dict]:
    _load_server(db, server_id)
    records = list(db.scalars(select(ContainerRecord).where(ContainerRecord.source_server_id == server_id,
                                                            ContainerRecord.project_id.is_(None))))
    return compose_projects(records)


# ------------------------------------------------- project containers & groups
@router.post("/projects/{project_id}/source-containers", status_code=201)
def add_source_containers(project_id: uuid.UUID, body: AddContainersIn, db: Session = Depends(get_db),
                          user: User = Depends(require(Perm.SOURCE_SERVER_DISCOVER))) -> dict:
    """Snapshot explicitly selected discovered containers into the project."""
    load_project(db, user, project_id, Perm.SOURCE_WRITE)
    _load_server(db, body.source_server_id)
    selected = list(db.scalars(select(ContainerRecord).where(
        ContainerRecord.id.in_(body.container_ids), ContainerRecord.source_server_id == body.source_server_id,
        ContainerRecord.project_id.is_(None))))
    if len(selected) != len(set(body.container_ids)):
        raise APIError(422, "unknown_containers", "some containers were not found in the latest discovery")
    created = []
    for r in selected:
        copy = ContainerRecord(project_id=project_id, source_server_id=r.source_server_id, container_id=r.container_id,
                               name=r.name, state=r.state, image_reference=r.image_reference, image_id=r.image_id,
                               compose_project=r.compose_project, compose_service=r.compose_service,
                               observation=r.observation, observed_at=r.observed_at)
        db.add(copy)
        created.append(copy)
    db.flush()
    projects = {r.compose_project for r in selected if r.compose_project}
    selected_ids = {r.container_id for r in selected}
    related = []
    if projects:
        related = [container_summary(r) for r in db.scalars(select(ContainerRecord).where(
            ContainerRecord.source_server_id == body.source_server_id, ContainerRecord.project_id.is_(None),
            ContainerRecord.compose_project.in_(projects))) if r.container_id not in selected_ids]
    record(db, "project.source_containers.add", user=user, project_id=project_id,
           details={"source_server_id": str(body.source_server_id), "containers": [r.name for r in selected]})
    db.commit()
    return {"containers": [container_summary(r) for r in created],
            "related_suggestions": related,
            "note": "Related containers from the same Compose project are suggestions only; add them explicitly."}


@router.get("/projects/{project_id}/source-containers")
def list_project_containers(project_id: uuid.UUID, db: Session = Depends(get_db),
                            user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    return [container_summary(r) for r in db.scalars(select(ContainerRecord).where(
        ContainerRecord.project_id == project_id, ContainerRecord.source_server_id.is_not(None))
        .order_by(ContainerRecord.name))]


def _group_out(g: ContainerGroup) -> dict[str, Any]:
    return {"id": str(g.id), "project_id": str(g.project_id), "name": g.name,
            "source_server_id": str(g.source_server_id) if g.source_server_id else None,
            "container_ids": g.container_record_ids or [], "compose_projects": g.compose_projects or [],
            "invocation_ids": g.invocation_ids or [], "target_cluster": g.target_cluster,
            "target_namespace": g.target_namespace, "mixed_projects_confirmed": g.mixed_projects_confirmed,
            "notes": g.notes}


def _validate_group_members(db: Session, project_id: uuid.UUID, ids: list[uuid.UUID],
                            confirm_mixed: bool) -> tuple[list[ContainerRecord], uuid.UUID | None, list[str]]:
    records = list(db.scalars(select(ContainerRecord).where(ContainerRecord.id.in_(ids),
                                                            ContainerRecord.project_id == project_id)))
    if len(records) != len(set(ids)):
        raise APIError(422, "unknown_containers", "containers must first be added to the project")
    servers = {r.source_server_id for r in records}
    if len(servers) > 1:
        raise APIError(422, "multiple_source_hosts", "a group must contain containers from a single source host")
    projects = sorted({r.compose_project or NO_LABEL for r in records})
    if len(projects) > 1 and not confirm_mixed:
        raise APIError(409, "mixed_compose_projects",
                       f"selected containers belong to different Compose projects {projects}; "
                       "set confirm_mixed_projects=true to combine them deliberately")
    return records, next(iter(servers)), projects


@router.post("/projects/{project_id}/container-groups", status_code=201)
def create_group(project_id: uuid.UUID, body: GroupIn, db: Session = Depends(get_db),
                 user: User = Depends(require(Perm.SOURCE_WRITE))) -> dict:
    load_project(db, user, project_id, Perm.SOURCE_WRITE)
    records, server_id, projects = _validate_group_members(db, project_id, body.container_ids,
                                                           body.confirm_mixed_projects)
    g = ContainerGroup(project_id=project_id, name=body.name, source_server_id=server_id,
                       container_record_ids=[str(r.id) for r in records],
                       compose_projects=[p for p in projects if p != NO_LABEL], invocation_ids=[],
                       target_cluster=body.target_cluster, target_namespace=body.target_namespace,
                       mixed_projects_confirmed=len(projects) > 1, notes=body.notes)
    db.add(g)
    db.flush()
    record(db, "container_group.create", user=user, project_id=project_id, target_type="container_group",
           target_id=g.id, details={"containers": [r.name for r in records], "compose_projects": projects,
                                    "mixed_confirmed": len(projects) > 1, "target_namespace": body.target_namespace})
    db.commit()
    return _group_out(g)


@router.get("/projects/{project_id}/container-groups")
def list_groups(project_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    return [_group_out(g) for g in db.scalars(select(ContainerGroup).where(ContainerGroup.project_id == project_id)
                                              .order_by(ContainerGroup.created_at))]


def _load_group(db: Session, user: User, group_id: uuid.UUID, perm: Perm) -> ContainerGroup:
    g = db.get(ContainerGroup, group_id)
    if g is None:
        raise APIError(404, "not_found", "container group not found")
    load_project(db, user, g.project_id, perm)
    return g


@router.patch("/container-groups/{group_id}")
def patch_group(group_id: uuid.UUID, body: GroupPatch, db: Session = Depends(get_db),
                user: User = Depends(require(Perm.SOURCE_WRITE))) -> dict:
    g = _load_group(db, user, group_id, Perm.SOURCE_WRITE)
    changes = body.model_dump(exclude_unset=True)
    confirm = changes.pop("confirm_mixed_projects", False)
    if "container_ids" in changes:
        records, server_id, projects = _validate_group_members(db, g.project_id, changes.pop("container_ids"), confirm)
        g.container_record_ids = [str(r.id) for r in records]
        g.source_server_id = server_id
        g.compose_projects = [p for p in projects if p != NO_LABEL]
        g.mixed_projects_confirmed = len(projects) > 1
    for k, v in changes.items():
        setattr(g, k, v)
    record(db, "container_group.update", user=user, project_id=g.project_id, target_type="container_group",
           target_id=g.id, details={"fields": sorted(body.model_dump(exclude_unset=True))})
    db.commit()
    return _group_out(g)


@router.post("/container-groups/{group_id}/discover-compose")
def discover_group_compose(group_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                           crypto: Crypto = Depends(get_crypto), settings: Settings = Depends(get_settings_dep),
                           artifacts: ArtifactStore = Depends(get_artifacts),
                           user: User = Depends(require(Perm.SOURCE_WRITE))) -> dict:
    """Read the group's Compose and env files from the source host and create invocations."""
    g = _load_group(db, user, group_id, Perm.SOURCE_WRITE)
    if not has_permission(user.role, Perm.SOURCE_SERVER_DISCOVER):
        raise APIError(403, "forbidden", "missing permission source_server:discover")
    if g.source_server_id is None:
        raise APIError(409, "no_source_host", "group has no source host")
    server = _load_server(db, g.source_server_id)
    try:
        with _connector(request, db, server, crypto, settings) as conn:
            report = discover_compose_for_group(db, g, server, conn, crypto=crypto, artifacts=artifacts, user=user)
    except (SSHError, SourceError, ValueError) as exc:
        db.rollback()
        raise _source_failure(exc) from exc
    record(db, "container_group.discover_compose", user=user, project_id=g.project_id, target_type="container_group",
           target_id=g.id, details={
               "projects": [{k: p[k] for k in ("compose_project", "status", "invocation_id")} for p in report["projects"]],
               "files_read": [f["path"] for p in report["projects"] for f in p["files"] if f["status"] == "ok"]})
    db.commit()
    return report


@router.get("/container-groups/{group_id}/image-comparison")
def group_image_comparison(group_id: uuid.UUID, db: Session = Depends(get_db),
                           user: User = Depends(require(Perm.PROJECT_READ))) -> list[dict]:
    g = _load_group(db, user, group_id, Perm.PROJECT_READ)
    return image_comparison(db, g)

"""One-command server enrollment (see app.services.enrollment for the flow)."""

from __future__ import annotations

import re
import uuid
from typing import Any

from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm
from app.core.config import Settings
from app.core.security import Crypto
from app.database.session import get_db
from app.models.entities import ServerEnrollment, SourceServer, User
from app.services import enrollment as svc

from .deps import APIError, get_crypto, get_settings_dep, require
from .source_servers import _check_host, _check_roots, server_out

router = APIRouter(tags=["enrollment"])


class EnrollmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    platform_url: str = Field(max_length=500)
    allowed_roots: list[str] = Field(default_factory=list)
    host: str | None = None
    restrict_from_ip: str | None = None

    _v_host = field_validator("host")(_check_host)
    _v_roots = field_validator("allowed_roots")(_check_roots)

    @field_validator("platform_url")
    @classmethod
    def _v_url(cls, v: str) -> str:
        return svc.normalize_platform_url(v)

    @field_validator("restrict_from_ip")
    @classmethod
    def _v_ip(cls, v: str | None) -> str | None:
        try:
            return svc.check_ip(v)
        except ValueError as exc:
            raise ValueError("restrict_from_ip must be an IP address") from exc


class CodeIn(BaseModel):
    code: str = Field(min_length=10, max_length=20000)
    host: str | None = None

    _v_host = field_validator("host")(_check_host)


def _safe_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "-", name)[:80] or "server"


def _api_error(exc: svc.EnrollmentError) -> APIError:
    return APIError(exc.status, exc.code, str(exc))


def _client_ip(request: Request) -> str | None:
    """Address the server called back from: the hop nginx appended, else the direct peer."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[-1].strip() or None
    return request.client.host if request.client else None


def _valid_host(host: str | None) -> bool:
    if not host:
        return False
    try:
        _check_host(host)
    except ValueError:
        return False
    return True


def _finish(request: Request, db: Session, crypto: Crypto, settings: Settings, e: ServerEnrollment,
            data: Any, host: str | None, user: User | None) -> dict[str, Any]:
    try:
        report = svc.parse_report(data)
        if not _valid_host(host):
            raise svc.EnrollmentError(422, "address_required",
                                      "the server address is unknown: enter it and try again")
        server = svc.complete(db, crypto, settings, e, report, str(host), request.app.state.host_key_scanner,
                              request.app.state.connector_factory)
    except svc.EnrollmentError as exc:
        record(db, "source_server.enroll", user=user, target_type="server_enrollment", target_id=e.id,
               result="failure", details={"code": exc.code, "message": str(exc), "host": host})
        db.commit()
        raise _api_error(exc) from exc
    record(db, "source_server.enroll", user=user, target_type="source_server", target_id=server.id,
           details={"host": server.host, "port": server.port, "username": server.username,
                    "host_key_fingerprint": server.host_key_fingerprint, "allowed_roots": server.allowed_roots,
                    "enrollment_id": str(e.id)})
    db.commit()
    return {"status": "completed", "message": e.message, "server": server_out(server)}


# ------------------------------------------------------------- admin endpoints
@router.post("/source-servers/enrollments", status_code=201)
def create(body: EnrollmentIn, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto),
           user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    if db.scalar(select(SourceServer).where(SourceServer.name == body.name)):
        raise APIError(409, "conflict", "a server with this name already exists")
    e, token = svc.create_enrollment(db, crypto, name=body.name, platform_url=body.platform_url,
                                     allowed_roots=body.allowed_roots, host_override=body.host,
                                     restrict_from_ip=body.restrict_from_ip, created_by=user.id)
    record(db, "source_server.enrollment_create", user=user, target_type="server_enrollment", target_id=e.id,
           details={"name": e.name, "allowed_roots": e.allowed_roots, "host": e.host_override,
                    "restrict_from_ip": e.restrict_from_ip})
    db.commit()
    return {**svc.enrollment_out(e), "commands": svc.commands(e.platform_url, token)}


@router.get("/source-servers/enrollments/{enrollment_id}")
def status(enrollment_id: uuid.UUID, db: Session = Depends(get_db),
           _: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    e = db.get(ServerEnrollment, enrollment_id)
    if e is None:
        raise APIError(404, "not_found", "enrollment not found")
    out = svc.enrollment_out(e)
    db.commit()  # persists an "expired" transition
    return out


@router.post("/source-servers/enrollments/{enrollment_id}/code")
def complete_with_code(enrollment_id: uuid.UUID, body: CodeIn, request: Request, db: Session = Depends(get_db),
                       crypto: Crypto = Depends(get_crypto), settings: Settings = Depends(get_settings_dep),
                       user: User = Depends(require(Perm.SOURCE_SERVER_MANAGE))) -> dict:
    """Finish an enrollment for a server that cannot reach the platform: paste the code it printed."""
    try:
        token, data = svc.decode_code(body.code)
        e = svc.find_by_token(db, crypto, token)
    except svc.EnrollmentError as exc:
        db.commit()
        raise _api_error(exc) from exc
    if e.id != enrollment_id:
        raise APIError(422, "invalid_code", "this enrollment code belongs to a different server")
    return _finish(request, db, crypto, settings, e, data, body.host or e.host_override, user)


# ------------------------------------------------- token endpoints (no session)
@router.get("/enroll/{token}/script", response_class=PlainTextResponse)
def script(token: str, db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto)) -> PlainTextResponse:
    try:
        e = svc.find_by_token(db, crypto, token)
    except svc.EnrollmentError as exc:
        db.commit()
        return PlainTextResponse(f"echo 'Docker to OpenShift: {exc}' >&2; exit 1\n", status_code=exc.status)
    return PlainTextResponse(svc.render_script(e, token), media_type="text/x-shellscript",
                             headers={"Cache-Control": "no-store",
                                      "Content-Disposition": f'attachment; filename="enroll-{_safe_filename(e.name)}.sh"'})


@router.post("/enroll/{token}/complete")
def complete(token: str, request: Request, data: Any = Body(...), db: Session = Depends(get_db),
             crypto: Crypto = Depends(get_crypto), settings: Settings = Depends(get_settings_dep)) -> dict:
    try:
        e = svc.find_by_token(db, crypto, token)
    except svc.EnrollmentError as exc:
        db.commit()
        raise _api_error(exc) from exc
    return _finish(request, db, crypto, settings, e, data, e.host_override or _client_ip(request), None)

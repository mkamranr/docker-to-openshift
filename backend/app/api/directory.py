"""Active Directory sign-in settings (platform admin) and a connection test.

No directory service account: the test signs in as the user whose name and password the administrator types
(for example their own). That password is used for the one bind and is not stored or logged.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth import directory as ad
from app.auth.rbac import Perm, Role
from app.database.session import get_db
from app.models.entities import DirectorySettings, User

from .deps import APIError, require

router = APIRouter(tags=["directory"])


def directory_row(db: Session) -> DirectorySettings:
    row = db.get(DirectorySettings, 1)
    if row is None:
        row = DirectorySettings(id=1)
        db.add(row)
        db.flush()
    return row


def config_from_row(row: DirectorySettings) -> ad.DirectoryConfig:
    return ad.DirectoryConfig(
        hosts=tuple(h.strip() for h in (row.hosts or "").split(",") if h.strip()), domain=row.domain or "",
        security=row.security, port=row.port, allow_plain=row.allow_plain, ca_cert_pem=row.ca_cert_pem or None,
        netbios=row.netbios or None, base_dn=row.base_dn or None, timeout_seconds=row.timeout_seconds)


def connector(request: Request) -> ad.Connect:
    """The LDAP connect function (tests replace it with an offline mock directory)."""
    return getattr(request.app.state, "directory_connect", None) or ad.ldap_connect


class DirectoryIn(BaseModel):
    enabled: bool = False
    hosts: list[str] = Field(default_factory=list, max_length=10)
    port: int | None = Field(default=None, ge=1, le=65535)
    security: str = "ldaps"
    allow_plain: bool = False
    ca_cert_pem: str | None = Field(default=None, max_length=100_000)
    domain: str = Field(default="", max_length=255)
    netbios: str | None = Field(default=None, max_length=15)
    base_dn: str | None = Field(default=None, max_length=1000)
    default_role: Role = Role.VIEWER
    timeout_seconds: int = Field(default=10, ge=2, le=60)

    @field_validator("hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        return [h.strip() for h in v if h.strip()]

    @field_validator("ca_cert_pem", "netbios", "base_dn")
    @classmethod
    def _blank(cls, v: str | None) -> str | None:
        return (v or "").strip() or None

    def config(self) -> ad.DirectoryConfig:
        return ad.DirectoryConfig(hosts=tuple(self.hosts), domain=self.domain.strip().lower(), security=self.security,
                                  port=self.port, allow_plain=self.allow_plain, ca_cert_pem=self.ca_cert_pem,
                                  netbios=self.netbios, base_dn=self.base_dn, timeout_seconds=self.timeout_seconds)


class DirectoryTestIn(BaseModel):
    settings: DirectoryIn
    username: str = Field(min_length=1, max_length=300)
    password: str = Field(min_length=1, max_length=1024)


def _out(row: DirectorySettings) -> dict:
    cfg = config_from_row(row)
    return {"enabled": row.enabled, "hosts": list(cfg.hosts), "port": row.port, "effective_port": cfg.effective_port,
            "security": row.security, "allow_plain": row.allow_plain, "ca_cert_pem": row.ca_cert_pem,
            "domain": row.domain, "netbios": row.netbios, "base_dn": row.base_dn, "search_base": cfg.search_base
            if row.domain else None, "default_role": row.default_role, "timeout_seconds": row.timeout_seconds,
            "problems": ad.validate_config(cfg) if row.enabled or row.hosts else [],
            "updated_at": row.updated_at.isoformat() if row.updated_at else None, "updated_by": row.updated_by}


@router.get("/admin/directory")
def get_directory(db: Session = Depends(get_db), _: User = Depends(require(Perm.SETTINGS_ADMIN))) -> dict:
    out = _out(directory_row(db))
    db.commit()
    return out


@router.put("/admin/directory")
def put_directory(body: DirectoryIn, db: Session = Depends(get_db),
                  user: User = Depends(require(Perm.SETTINGS_ADMIN))) -> dict:
    cfg = body.config()
    problems = ad.validate_config(cfg)
    if body.enabled and problems:
        raise APIError(422, "invalid_directory_settings", "; ".join(problems))
    row = directory_row(db)
    before = _out(row)
    row.enabled, row.hosts, row.port, row.security = body.enabled, ",".join(cfg.hosts), body.port, body.security
    row.allow_plain = body.allow_plain and body.security == "plain"
    row.ca_cert_pem, row.domain, row.netbios, row.base_dn = body.ca_cert_pem, cfg.domain, body.netbios, body.base_dn
    row.default_role, row.timeout_seconds, row.updated_by = body.default_role.value, body.timeout_seconds, user.username
    after = _out(row)
    changed = {k: {"from": before[k], "to": after[k]} for k in after
               if k not in ("ca_cert_pem", "updated_at", "updated_by", "problems") and before[k] != after[k]}
    if before["ca_cert_pem"] != after["ca_cert_pem"]:
        changed["ca_cert_pem"] = "changed"
    record(db, "directory.settings.update", user=user, details=changed)
    db.commit()
    return _out(row)


@router.post("/admin/directory/test")
def test_directory(body: DirectoryTestIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require(Perm.SETTINGS_ADMIN))) -> dict:
    """Sign in as `username` with the (unsaved) settings. Nothing is stored."""
    try:
        found = ad.authenticate(body.settings.config(), body.username, body.password, connect=connector(request))
    except ad.DirectoryError as exc:
        record(db, "directory.test", user=user, result="failure",
               details={"username": body.username, "code": exc.code})
        db.commit()
        return {"ok": False, "code": exc.code, "message": exc.message}
    record(db, "directory.test", user=user, details={"username": found.username})
    db.commit()
    return {"ok": True, "message": f"signed in as {found.username}", "user": {
        "username": found.username, "display_name": found.display_name, "email": found.email}}

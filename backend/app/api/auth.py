"""Authentication and user administration."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth import directory as ad
from app.auth.rbac import Perm, Role
from app.core.config import Settings
from app.core.security import Crypto, hash_password, new_session_token, verify_password
from app.database.session import get_db
from app.models.entities import User, UserSession

from .deps import APIError, current_user, get_crypto, get_settings_dep, require
from .directory import config_from_row, connector, directory_row

AD_PASSWORD = "!directory"  # AD users have no local password (verify_password never accepts this)

router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime


class UserOut(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str | None
    role: str
    is_active: bool
    auth_source: str = "local"
    last_login_at: datetime | None = None
    created_at: datetime | None = None


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=150, pattern=r"^[A-Za-z0-9_.@-]+$")
    password: str = Field(min_length=12, max_length=1024)
    display_name: str | None = None
    role: Role


class UserPatch(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    display_name: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, min_length=12, max_length=1024)  # local users only (reset)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)


def user_out(u: User) -> UserOut:
    return UserOut(id=u.id, username=u.username, display_name=u.display_name, role=u.role, is_active=u.is_active,
                   auth_source=u.auth_source or "local", last_login_at=u.last_login_at, created_at=u.created_at)


def _revoke_sessions(db: Session, user_id: uuid.UUID, keep_hash: str | None = None) -> None:
    for sess in db.scalars(select(UserSession).where(UserSession.user_id == user_id, UserSession.revoked.is_(False))):
        if sess.token_hash != keep_hash:
            sess.revoked = True


class LoginLimiter:
    """In-process failure counter per username+client. Sufficient for a single
    API instance; replace with Redis when scaling horizontally."""

    def __init__(self, max_failures: int, lockout_seconds: int):
        self.max_failures = max_failures
        self.lockout = lockout_seconds
        self._failures: dict[str, list[float]] = {}

    def blocked(self, key: str) -> bool:
        now = time.monotonic()
        recent = [t for t in self._failures.get(key, []) if now - t < self.lockout]
        self._failures[key] = recent
        return len(recent) >= self.max_failures

    def fail(self, key: str) -> None:
        self._failures.setdefault(key, []).append(time.monotonic())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


@router.post("/auth/login", response_model=LoginResponse)
def login(
    body: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    crypto: Crypto = Depends(get_crypto),
    settings: Settings = Depends(get_settings_dep),
) -> LoginResponse:
    limiter: LoginLimiter = request.app.state.login_limiter
    key = f"{body.username.lower()}|{request.client.host if request.client else '-'}"
    if limiter.blocked(key):
        raise APIError(status.HTTP_429_TOO_MANY_REQUESTS, "rate_limited", "too many failed attempts; try later")
    def denied(reason: str) -> APIError:
        limiter.fail(key)
        record(db, "auth.login", result="failure", details={"username": body.username, "reason": reason})
        db.commit()
        return APIError(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", "invalid username or password")

    # Local accounts first (the bootstrap administrator always works, even when the directory is down).
    user = db.scalar(select(User).where(User.username == body.username, User.auth_source == "local"))
    if user is not None:
        if not user.is_active or not verify_password(body.password, user.password_hash):
            raise denied("local password" if user.is_active else "disabled")
    else:
        directory = directory_row(db)
        if not directory.enabled:
            raise denied("unknown user")
        try:
            found = ad.authenticate(config_from_row(directory), body.username, body.password,
                                    connect=connector(request))
        except ad.DirectoryError as exc:
            if exc.code in ("unavailable", "tls_error"):
                record(db, "auth.login", result="failure", details={"username": body.username, "reason": exc.code})
                db.commit()
                raise APIError(status.HTTP_503_SERVICE_UNAVAILABLE, "directory_unavailable",
                               "Active Directory cannot be reached right now; try again or ask an administrator")
            raise denied(f"directory: {exc.code}")
        user = db.scalar(select(User).where(User.username == found.username))
        if user is not None and user.auth_source != "ad":
            raise denied("directory user name is taken by a local account")
        if user is None:
            user = User(username=found.username, display_name=found.display_name, role=directory.default_role,
                        password_hash=AD_PASSWORD, auth_source="ad")
            db.add(user)
            db.flush()
            record(db, "admin.user.create", user=user, target_type="user", target_id=user.id,
                   details={"role": user.role, "via": "first Active Directory sign-in"})
        elif not user.is_active:
            limiter.fail(key)
            record(db, "auth.login", user=user, result="failure", details={"reason": "disabled"})
            db.commit()
            raise APIError(status.HTTP_403_FORBIDDEN, "account_disabled",
                           "your account is disabled in this application; ask an administrator")
        if found.display_name:
            user.display_name = found.display_name
    limiter.reset(key)
    user.last_login_at = datetime.now(timezone.utc)
    token = new_session_token()
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.session_ttl_minutes)
    db.add(UserSession(user_id=user.id, token_hash=crypto.hash_token(token), expires_at=expires))
    record(db, "auth.login", user=user)
    db.commit()
    return LoginResponse(access_token=token, expires_at=expires)


@router.post("/auth/logout", status_code=204)
def logout(
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    crypto: Crypto = Depends(get_crypto),
) -> None:
    token = request.headers["authorization"].split(" ", 1)[1].strip()
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == crypto.hash_token(token)))
    if sess:
        sess.revoked = True
    record(db, "auth.logout", user=user)
    db.commit()


@router.get("/auth/me", response_model=UserOut)
def me(user: User = Depends(current_user)) -> UserOut:
    return user_out(user)


@router.get("/auth/options")
def auth_options(db: Session = Depends(get_db)) -> dict:
    """Public: what the sign-in page should offer (no secrets)."""
    row = directory_row(db)
    db.commit()
    return {"directory_enabled": row.enabled, "domain": row.domain if row.enabled else None}


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChange, request: Request, user: User = Depends(current_user),
                    db: Session = Depends(get_db), crypto: Crypto = Depends(get_crypto)) -> None:
    """Local accounts only: Active Directory passwords are changed in AD, never here."""
    if user.auth_source != "local":
        raise APIError(status.HTTP_409_CONFLICT, "password_managed_by_directory",
                       "your password is managed by Active Directory; change it there")
    if not verify_password(body.current_password, user.password_hash):
        record(db, "auth.password.change", user=user, result="failure")
        db.commit()
        raise APIError(status.HTTP_400_BAD_REQUEST, "wrong_password", "the current password is not correct")
    if body.new_password == body.current_password:
        raise APIError(status.HTTP_400_BAD_REQUEST, "same_password", "choose a different password")
    user.password_hash = hash_password(body.new_password)
    token = request.headers["authorization"].split(" ", 1)[1].strip()
    _revoke_sessions(db, user.id, keep_hash=crypto.hash_token(token))  # sign out other browsers
    record(db, "auth.password.change", user=user)
    db.commit()


@router.get("/admin/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(require(Perm.ADMIN_USERS))) -> list[UserOut]:
    return [user_out(u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/admin/users", response_model=UserOut, status_code=201)
def create_user(
    body: UserCreate, db: Session = Depends(get_db), admin: User = Depends(require(Perm.ADMIN_USERS))
) -> UserOut:
    if db.scalar(select(User).where(User.username == body.username)):
        raise APIError(status.HTTP_409_CONFLICT, "conflict", "username already exists")
    u = User(username=body.username, display_name=body.display_name, role=body.role.value,
             password_hash=hash_password(body.password))
    db.add(u)
    db.flush()
    record(db, "admin.user.create", user=admin, target_type="user", target_id=u.id, details={"role": u.role})
    db.commit()
    return user_out(u)


@router.patch("/admin/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserPatch, db: Session = Depends(get_db),
                admin: User = Depends(require(Perm.ADMIN_USERS))) -> UserOut:
    u = db.get(User, user_id)
    if u is None:
        raise APIError(status.HTTP_404_NOT_FOUND, "not_found", "user not found")
    changes: dict = {}
    if body.role is not None and body.role.value != u.role:
        if u.id == admin.id:
            raise APIError(status.HTTP_409_CONFLICT, "own_account", "you cannot change your own role")
        changes["role"] = {"from": u.role, "to": body.role.value}
    if body.is_active is not None and body.is_active != u.is_active:
        if u.id == admin.id:
            raise APIError(status.HTTP_409_CONFLICT, "own_account", "you cannot disable your own account")
        changes["is_active"] = {"from": u.is_active, "to": body.is_active}
    if body.password is not None:
        if u.auth_source != "local":
            raise APIError(status.HTTP_409_CONFLICT, "password_managed_by_directory",
                           "this user signs in with Active Directory; the password is managed there")
        changes["password"] = "reset"
    if body.display_name is not None and u.auth_source == "local" and body.display_name != (u.display_name or ""):
        changes["display_name"] = {"from": u.display_name, "to": body.display_name or None}
    removes_admin = u.role == Role.PLATFORM_ADMIN.value and u.is_active and (
        "role" in changes or changes.get("is_active", {}).get("to") is False)
    if removes_admin:
        admins = db.scalars(select(User).where(User.role == Role.PLATFORM_ADMIN.value, User.is_active.is_(True))).all()
        if len(admins) <= 1:
            raise APIError(status.HTTP_409_CONFLICT, "last_admin", "at least one active platform admin is required")
    if "role" in changes:
        u.role = body.role.value  # type: ignore[union-attr]
    if "is_active" in changes:
        u.is_active = bool(body.is_active)
    if "display_name" in changes:
        u.display_name = body.display_name or None
    if "password" in changes:
        u.password_hash = hash_password(body.password)  # type: ignore[arg-type]
    if ("is_active" in changes and not u.is_active) or "password" in changes or "role" in changes:
        _revoke_sessions(db, u.id)  # takes effect immediately; the user signs in again
    if changes:
        record(db, "admin.user.update", user=admin, target_type="user", target_id=u.id, details=changes)
    db.commit()
    return user_out(u)

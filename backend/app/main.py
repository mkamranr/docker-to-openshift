"""FastAPI application factory."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import (
    analysis, auth, dashboard, enrollment, inventory, invocations, jobs, llm, migrations, projects, quick, source_servers,
    sources,
)
from app.api import settings as settings_api  # aliased: `settings` is the config object in create_app
from app.api import directory as directory_api
from app.api.auth import LoginLimiter
from app.audit.log import correlation_id_var, record
from app.auth.rbac import Role
from app.core.config import Settings, get_settings
from app.core.security import Crypto, hash_password
from app.database.session import Base, get_engine, get_sessionmaker, init_engine
from app.jobs import core as job_core
from app.jobs.runner import JobRunner
from app.models.entities import User  # also registers all ORM tables on Base.metadata
from app.connectors.ssh import scan_host_key
from app.services.discovery import open_ssh_connector
from app.services.stores import ArtifactStore

log = logging.getLogger("cmp")
API_PREFIX = "/api/v1"


def _bootstrap_admin(settings: Settings) -> None:
    """Create the first administrator from configuration if no users exist."""
    if not (settings.bootstrap_admin_username and settings.bootstrap_admin_password):
        return
    from sqlalchemy.orm import Session

    with Session(get_engine()) as db:
        if db.scalar(select(User).limit(1)) is not None:
            return
        user = User(username=settings.bootstrap_admin_username, role=Role.PLATFORM_ADMIN.value,
                    password_hash=hash_password(settings.bootstrap_admin_password))
        db.add(user)
        db.flush()
        record(db, "admin.bootstrap", user=user)
        db.commit()
        log.info("bootstrap administrator %s created", settings.bootstrap_admin_username)


def _configure_jobs(app: FastAPI, settings: Settings) -> None:
    """Job execution strategy (see Settings.job_execution)."""
    runtime = job_core.JobRuntime(
        session_factory=get_sessionmaker(), settings=settings, crypto=app.state.crypto,
        artifacts=app.state.artifacts,
        # Resolved at call time so tests can replace app.state factories after startup.
        connector_factory=lambda *a, **kw: app.state.connector_factory(*a, **kw),
    )
    app.state.job_runtime = runtime
    app.state.job_runner = None
    if settings.job_execution == "eager":
        def run_now(job_id: uuid.UUID) -> None:
            claimed = job_core.claim(runtime.session_factory, "eager", job_id)
            if claimed:
                job_core.execute(runtime, *claimed)
        runtime.dispatch = run_now
    elif settings.job_execution == "inline":
        runner = JobRunner(runtime, concurrency=settings.job_concurrency,
                           poll_interval=settings.job_poll_interval_seconds, name="inline")
        app.state.job_runner = runner
        runtime.dispatch = runner.wake
    # "worker": jobs stay queued until `python -m app.jobs.worker` claims them.


@asynccontextmanager
async def _lifespan(app: FastAPI):
    runner = getattr(app.state, "job_runner", None)
    if runner is not None:
        runner.start()
    try:
        yield
    finally:
        if runner is not None:
            runner.stop()


def create_app(settings: Settings | None = None, *, create_schema: bool = False) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title="Container Migration Platform", version="1.2.0", lifespan=_lifespan,
                  openapi_url=f"{API_PREFIX}/openapi.json", docs_url=f"{API_PREFIX}/docs")
    app.state.settings = settings
    app.state.crypto = Crypto(settings.master_key)
    app.state.artifacts = ArtifactStore(settings.artifact_dir, app.state.crypto)
    app.state.login_limiter = LoginLimiter(settings.login_max_failures, settings.login_lockout_seconds)
    # Replaceable for tests; production always uses the SSH connector with host-key verification.
    app.state.connector_factory = open_ssh_connector
    app.state.llm_transport = None  # real network; tests inject an httpx.MockTransport
    app.state.host_key_scanner = scan_host_key

    init_engine(settings.database_url)
    if create_schema:  # tests / local SQLite only; production uses Alembic
        Base.metadata.create_all(get_engine())
    _bootstrap_admin(settings)
    _configure_jobs(app, settings)

    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                           allow_methods=["*"], allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"])

    @app.middleware("http")
    async def correlation_id(request: Request, call_next):
        cid = request.headers.get("x-correlation-id") or uuid.uuid4().hex
        cid = "".join(c for c in cid if c.isalnum() or c in "-_")[:64] or uuid.uuid4().hex
        token = correlation_id_var.set(cid)
        try:
            response = await call_next(request)
        finally:
            correlation_id_var.reset(token)
        response.headers["X-Correlation-ID"] = cid
        return response

    def _error(status_code: int, code: str, message: str, details=None) -> JSONResponse:
        body = {"error": {"code": code, "message": message, "correlation_id": correlation_id_var.get()}}
        if details is not None:
            body["error"]["details"] = details
        return JSONResponse(status_code=status_code, content=body)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        if isinstance(exc.detail, dict) and "code" in exc.detail:
            return _error(exc.status_code, exc.detail["code"], exc.detail["message"])
        return _error(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError):
        details = [{"loc": list(e.get("loc", [])), "msg": e.get("msg")} for e in exc.errors()]
        return _error(422, "validation_error", "request validation failed", details)

    @app.exception_handler(Exception)
    async def unhandled(_: Request, exc: Exception):  # pragma: no cover - defensive
        log.exception("unhandled error")
        return _error(500, "internal_error", "an internal error occurred")

    @app.get(f"{API_PREFIX}/health")
    def health() -> dict:
        return {"status": "ok"}

    for module in (auth, dashboard, projects, sources, invocations, inventory, enrollment, source_servers, analysis, llm, jobs, migrations,
                   quick, settings_api, directory_api):
        app.include_router(module.router, prefix=API_PREFIX)
    return app

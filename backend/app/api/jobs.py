"""Background jobs: typed submission, status, cancel/retry and SSE progress (spec §17, §25)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.log import record
from app.auth.rbac import Perm, Role, has_permission
from app.database.session import get_db, get_sessionmaker
from app.jobs import core
from app.jobs import handlers as _handlers  # noqa: F401  (registers job types)
from app.models.entities import ComposeInvocation, ContainerGroup, Job, JobEvent, SourceServer, User
from app.services.analysis import NotResolvedError
from app.services.compose_check import CheckNotPossible, check_preconditions

from .deps import APIError, current_user, load_project

router = APIRouter(tags=["jobs"])

STREAM_MAX_SECONDS = 3600
STREAM_POLL_SECONDS = 0.5
STREAM_KEEPALIVE_SECONDS = 15.0


def get_runtime(request: Request) -> core.JobRuntime:
    return request.app.state.job_runtime


class JobIn(BaseModel):
    type: str = Field(max_length=60)
    params: dict[str, Any] = Field(default_factory=dict)


def _need(user: User, perm: Perm) -> None:
    if not has_permission(user.role, perm):
        raise APIError(status.HTTP_403_FORBIDDEN, "forbidden", f"missing permission {perm.value}")


def _authorize_submit(db: Session, user: User, type_: str, params: BaseModel) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    """Per-type authorization and preconditions. Returns (project_id, source_server_id)."""
    if type_ in ("compatibility.analyze", "compose.config_check"):
        inv = db.get(ComposeInvocation, params.invocation_id)  # type: ignore[attr-defined]
        if inv is None:
            raise APIError(404, "not_found", "invocation not found")
        load_project(db, user, inv.project_id, Perm.SOURCE_WRITE)
        if type_ == "compose.config_check":
            _need(user, Perm.SOURCE_SERVER_DISCOVER)
            try:
                check_preconditions(db, inv)
            except CheckNotPossible as exc:
                raise APIError(409, exc.code, exc.message) from exc
            except NotResolvedError as exc:
                raise APIError(409, "not_resolved", str(exc)) from exc
            return inv.project_id, inv.source_server_id
        return inv.project_id, None
    if type_ == "source.discover":
        _need(user, Perm.SOURCE_SERVER_DISCOVER)
        server = db.get(SourceServer, params.source_server_id)  # type: ignore[attr-defined]
        if server is None:
            raise APIError(404, "not_found", "source server not found")
        if not server.enabled:
            raise APIError(409, "disabled", "source server is disabled")
        return None, server.id
    if type_ == "group.discover_compose":
        g = db.get(ContainerGroup, params.group_id)  # type: ignore[attr-defined]
        if g is None:
            raise APIError(404, "not_found", "container group not found")
        load_project(db, user, g.project_id, Perm.SOURCE_WRITE)
        _need(user, Perm.SOURCE_SERVER_DISCOVER)
        if g.source_server_id is None:
            raise APIError(409, "no_source_host", "group has no source host")
        return g.project_id, g.source_server_id
    raise APIError(422, "unknown_job_type", f"unknown job type {type_!r}")


def _authorize_read(db: Session, user: User, job: Job) -> None:
    if job.project_id is not None:
        load_project(db, user, job.project_id, Perm.PROJECT_READ)
    elif user.role != Role.PLATFORM_ADMIN.value and job.created_by != user.id:
        _need(user, Perm.SOURCE_SERVER_DISCOVER)


def _authorize_control(db: Session, user: User, job: Job) -> None:
    if job.project_id is not None:
        load_project(db, user, job.project_id, Perm.SOURCE_WRITE)
    else:
        _need(user, Perm.SOURCE_SERVER_DISCOVER)


def _load(db: Session, job_id: uuid.UUID) -> Job:
    job = db.get(Job, job_id)
    if job is None:
        raise APIError(404, "not_found", "job not found")
    return job


def _submit(db: Session, runtime: core.JobRuntime, user: User, type_: str, raw: dict[str, Any],
            retry_of: uuid.UUID | None = None) -> dict[str, Any]:
    spec = core.REGISTRY.get(type_)
    if spec is None:
        raise APIError(422, "unknown_job_type", f"unknown job type {type_!r}")
    try:
        params = spec.params.model_validate(raw)
    except ValidationError as exc:
        msg = "; ".join(f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise APIError(422, "validation_error", f"invalid job parameters: {msg}") from exc
    project_id, server_id = _authorize_submit(db, user, type_, params)
    job, dedup = core.submit(db, runtime, type_=type_, params=params, user=user, project_id=project_id,
                             source_server_id=server_id, retry_of=retry_of)
    if not dedup:
        record(db, "job.submit", user=user, project_id=project_id, target_type="job", target_id=job.id,
               details={"type": type_, "params": job.params, **({"retry_of": str(retry_of)} if retry_of else {})})
        db.commit()
    db.refresh(job)
    return {**core.job_out(job), "deduplicated": dedup}


@router.get("/job-types")
def job_types(_: User = Depends(current_user)) -> list[dict]:
    return [{"type": t.name, "title": t.title, "timeout_seconds": t.timeout_seconds,
             "params_schema": t.params.model_json_schema()} for t in core.REGISTRY.values()]


@router.post("/jobs", status_code=202)
def submit_job(body: JobIn, db: Session = Depends(get_db), runtime: core.JobRuntime = Depends(get_runtime),
               user: User = Depends(current_user)) -> dict:
    """Submit a typed job. An identical active job is returned instead of creating a duplicate."""
    return _submit(db, runtime, user, body.type, body.params)


@router.get("/jobs/{job_id}")
def get_job(job_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)) -> dict:
    job = _load(db, job_id)
    _authorize_read(db, user, job)
    return core.job_out(job)


@router.get("/projects/{project_id}/jobs")
def project_jobs(project_id: uuid.UUID, status_: str | None = Query(None, alias="status"),
                 limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
                 user: User = Depends(current_user)) -> list[dict]:
    load_project(db, user, project_id, Perm.PROJECT_READ)
    q = select(Job).where(Job.project_id == project_id)
    if status_:
        q = q.where(Job.status == status_)
    return [core.job_out(j) for j in db.scalars(q.order_by(Job.created_at.desc()).limit(limit))]


@router.get("/source-servers/{server_id}/jobs")
def server_jobs(server_id: uuid.UUID, limit: int = Query(20, ge=1, le=200), db: Session = Depends(get_db),
                user: User = Depends(current_user)) -> list[dict]:
    _need(user, Perm.SOURCE_SERVER_DISCOVER)
    q = select(Job).where(Job.source_server_id == server_id, Job.project_id.is_(None))
    return [core.job_out(j) for j in db.scalars(q.order_by(Job.created_at.desc()).limit(limit))]


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(current_user)) -> dict:
    job = _load(db, job_id)
    _authorize_control(db, user, job)
    if job.status in core.TERMINAL:
        raise APIError(409, "not_active", f"job is already {job.status}")
    core.request_cancel(db, job)
    record(db, "job.cancel", user=user, project_id=job.project_id, target_type="job", target_id=job.id,
           details={"type": job.type})
    db.commit()
    db.refresh(job)
    return core.job_out(job)


@router.post("/jobs/{job_id}/retry", status_code=202)
def retry_job(job_id: uuid.UUID, db: Session = Depends(get_db), runtime: core.JobRuntime = Depends(get_runtime),
              user: User = Depends(current_user)) -> dict:
    """Retry a failed or cancelled job as a new job (the original stays in the journal). Re-authorized."""
    job = _load(db, job_id)
    _authorize_control(db, user, job)
    if job.status not in ("failed", "cancelled"):
        raise APIError(409, "not_retryable", f"only failed or cancelled jobs can be retried (job is {job.status})")
    return _submit(db, runtime, user, job.type, dict(job.params), retry_of=job.id)


@router.get("/jobs/{job_id}/events")
def job_events(job_id: uuid.UUID, after: int = Query(0, ge=0), db: Session = Depends(get_db),
               user: User = Depends(current_user)) -> dict:
    """Polling alternative to the SSE stream."""
    job = _load(db, job_id)
    _authorize_read(db, user, job)
    evs = db.scalars(select(JobEvent).where(JobEvent.job_id == job_id, JobEvent.id > after)
                     .order_by(JobEvent.id).limit(500))
    return {"job": core.job_out(job), "events": [core.event_out(e) for e in evs]}


def _sse(event: str, data: dict[str, Any], event_id: int | None = None) -> str:
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


@router.get("/jobs/{job_id}/stream")
def stream_job(job_id: uuid.UUID, after: int | None = Query(None, ge=0),
               last_event_id: str | None = Header(default=None), db: Session = Depends(get_db),
               user: User = Depends(current_user)) -> StreamingResponse:
    """Server-sent events: `status` / `progress` / `log` events, then `end` when the job is finished.

    Resumable with `Last-Event-ID` (or `?after=`). Events carry handler messages only, never
    command arguments or secret values.
    """
    job = _load(db, job_id)
    _authorize_read(db, user, job)
    cursor = after if after is not None else (int(last_event_id) if (last_event_id or "").isdigit() else 0)
    factory = get_sessionmaker()

    def gen():
        pos = cursor
        idle = 0.0
        deadline = time.monotonic() + STREAM_MAX_SECONDS
        yield "retry: 3000\n\n"
        while True:
            with factory() as s:
                evs = list(s.scalars(select(JobEvent).where(JobEvent.job_id == job_id, JobEvent.id > pos)
                                     .order_by(JobEvent.id).limit(200)))
                current = s.get(Job, job_id)
                snapshot = core.job_out(current) if current else None
            for ev in evs:
                pos = ev.id
                yield _sse(ev.kind, core.event_out(ev), ev.id)
            if snapshot is None or (snapshot["status"] in core.TERMINAL and not evs):
                yield _sse("end", snapshot or {"status": "deleted"})
                return
            if time.monotonic() > deadline:
                return
            if not evs:
                time.sleep(STREAM_POLL_SECONDS)
                idle += STREAM_POLL_SECONDS
                if idle >= STREAM_KEEPALIVE_SECONDS:
                    idle = 0.0
                    yield ": keepalive\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

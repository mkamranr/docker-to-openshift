"""Job journal, typed job registry and execution primitives.

Design (an "equivalent persistent job system" per spec §4, chosen over Celery + Redis so the
air-gapped deployment needs no extra broker):

* The ``jobs`` table is the journal. Jobs are claimed with a conditional UPDATE
  (``status='queued'`` -> ``running``) and a fresh lease token, which works on PostgreSQL and
  SQLite and lets any number of worker processes/threads compete safely.
* Every later state change is conditioned on the lease token, so a job that was reclaimed as
  interrupted (lost heartbeat) or timed out cannot be overwritten by a late worker.
* Every job type is registered with a Pydantic parameter model; only ids and flags are stored.
* Progress/log events go to ``job_events`` (streamed over SSE) and are redacted.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.audit.log import correlation_id_var
from app.core.config import Settings
from app.core.redaction import MASK, is_sensitive_value, redact_url_credentials
from app.core.security import Crypto
from app.models.entities import JOB_ACTIVE, Job, JobEvent, User

log = logging.getLogger("cmp.jobs")
TERMINAL = ("succeeded", "failed", "cancelled")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def safe_message(text: str, limit: int = 1000) -> str:
    """Redact credentials and value-like tokens from an event/error message."""
    words = redact_url_credentials(str(text)).split(" ")
    return " ".join(MASK if is_sensitive_value(w.strip("'\",;:()[]{}")) else w for w in words)[:limit]


# ------------------------------------------------------------------ runtime
@dataclass
class JobRuntime:
    """Everything a handler may use. Built from app.state in the API, from settings in a worker."""

    session_factory: sessionmaker[Session]
    settings: Settings
    crypto: Crypto
    artifacts: Any
    connector_factory: Callable[..., Any]
    llm_transport: Any = None
    dispatch: Callable[[uuid.UUID], None] = field(default=lambda _id: None)


class JobFailure(Exception):
    """Expected failure with a stable code; the message must not contain secrets."""

    def __init__(self, code: str, message: str, result: dict[str, Any] | None = None):
        super().__init__(message)
        self.code, self.message, self.result = code, message, result


class JobCancelled(Exception):
    pass


class LeaseLost(Exception):
    """The job was reclaimed (interrupted / timed out); this worker must stop touching it."""


# ----------------------------------------------------------------- registry
@dataclass
class JobType:
    name: str
    title: str
    params: type[BaseModel]
    handler: Callable[["JobContext", Any], dict[str, Any]]
    timeout_seconds: int = 900


REGISTRY: dict[str, JobType] = {}


def job_type(name: str, *, title: str, params: type[BaseModel], timeout_seconds: int = 900):
    def deco(fn: Callable[["JobContext", Any], dict[str, Any]]):
        REGISTRY[name] = JobType(name, title, params, fn, timeout_seconds)
        return fn

    return deco


# ------------------------------------------------------------------- events
def add_event(db: Session, job_id: uuid.UUID, kind: str, message: str, *, level: str = "info",
              progress: int | None = None, data: dict[str, Any] | None = None) -> JobEvent:
    ev = JobEvent(job_id=job_id, kind=kind, level=level, message=safe_message(message), progress=progress, data=data)
    db.add(ev)
    db.flush()
    return ev


# ------------------------------------------------------------------ context
class JobContext:
    def __init__(self, runtime: JobRuntime, job: Job, lease: str, db: Session, user: User | None):
        self.runtime, self.job_id, self.lease = runtime, job.id, lease
        self.db, self.user = db, user
        self.project_id, self.type = job.project_id, job.type

    def _touch(self, **values: Any) -> bool:
        with self.runtime.session_factory() as s:
            res = s.execute(update(Job).where(Job.id == self.job_id, Job.lease_token == self.lease,
                                              Job.status == "running").values(heartbeat_at=_now(), **values))
            if res.rowcount != 1:
                s.rollback()
                return False
            s.commit()
            return True

    def _event(self, kind: str, message: str, **kw: Any) -> None:
        with self.runtime.session_factory() as s:
            add_event(s, self.job_id, kind, message, **kw)
            s.commit()

    def progress(self, pct: int, message: str) -> None:
        """Checkpoint: commits the handler's work so far, then records progress and honours cancellation.

        Call it only where the handler's state is consistent (e.g. before or after a unit of work).
        """
        self.db.commit()
        pct = max(0, min(99, int(pct)))
        if not self._touch(progress=pct, message=safe_message(message)):
            raise LeaseLost()
        self._event("progress", message, progress=pct)
        self.check_cancelled()

    def log(self, message: str, level: str = "info") -> None:
        self._event("log", message, level=level)

    def check_cancelled(self) -> None:
        with self.runtime.session_factory() as s:
            row = s.execute(select(Job.cancel_requested, Job.lease_token).where(Job.id == self.job_id)).one()
        if row.lease_token != self.lease:
            raise LeaseLost()
        if row.cancel_requested:
            raise JobCancelled()


# ------------------------------------------------------------------- submit
def dedupe_key(type_: str, params: dict[str, Any]) -> str:
    return hashlib.sha256(f"{type_}|{json.dumps(params, sort_keys=True, default=str)}".encode()).hexdigest()


def active_duplicate(db: Session, key: str) -> Job | None:
    return db.scalar(select(Job).where(Job.dedupe_key == key, Job.status.in_(JOB_ACTIVE)))


def submit(db: Session, runtime: JobRuntime, *, type_: str, params: BaseModel, user: User | None,
           project_id: uuid.UUID | None, source_server_id: uuid.UUID | None,
           retry_of: uuid.UUID | None = None) -> tuple[Job, bool]:
    """Create (or return the active duplicate of) a job. Commits. Returns (job, deduplicated)."""
    spec = REGISTRY[type_]
    data = params.model_dump(mode="json")
    key = dedupe_key(type_, data)
    existing = active_duplicate(db, key)
    if existing is not None:
        return existing, True
    job = Job(type=type_, project_id=project_id, source_server_id=source_server_id, params=data, dedupe_key=key,
              status="queued", timeout_seconds=spec.timeout_seconds, created_by=user.id if user else None,
              retry_of=retry_of, message="queued")
    try:
        db.add(job)
        db.flush()
    except IntegrityError:  # a concurrent submit won the partial unique index
        db.rollback()
        existing = active_duplicate(db, key)
        if existing is None:
            raise
        return existing, True
    add_event(db, job.id, "status", "queued", data={"status": "queued"})
    db.commit()
    runtime.dispatch(job.id)
    db.refresh(job)
    return job, False


def request_cancel(db: Session, job: Job) -> None:
    """Queued jobs are cancelled immediately; running jobs stop at their next checkpoint."""
    if job.status == "queued":
        res = db.execute(update(Job).where(Job.id == job.id, Job.status == "queued").values(
            status="cancelled", cancel_requested=True, finished_at=_now(), message="cancelled before start"))
        if res.rowcount == 1:
            add_event(db, job.id, "status", "cancelled before start", data={"status": "cancelled"})
            return
        db.refresh(job)
    if job.status == "running":
        db.execute(update(Job).where(Job.id == job.id).values(cancel_requested=True))
        add_event(db, job.id, "log", "cancellation requested")


# ---------------------------------------------------------------- execution
def claim(factory: sessionmaker[Session], worker_id: str, job_id: uuid.UUID | None = None) -> tuple[uuid.UUID, str] | None:
    with factory() as s:
        q = select(Job.id).where(Job.status == "queued", Job.cancel_requested.is_(False))
        if job_id is not None:
            q = q.where(Job.id == job_id)
        candidates = list(s.scalars(q.order_by(Job.created_at).limit(5)))
        for cid in candidates:
            lease = uuid.uuid4().hex
            res = s.execute(update(Job).where(Job.id == cid, Job.status == "queued").values(
                status="running", lease_token=lease, worker_id=worker_id[:200], started_at=_now(),
                heartbeat_at=_now(), attempts=Job.attempts + 1, message="running"))
            if res.rowcount == 1:
                add_event(s, cid, "status", "running", data={"status": "running", "worker": worker_id[:200]})
                s.commit()
                return cid, lease
            s.rollback()
    return None


def _finish(factory: sessionmaker[Session], job_id: uuid.UUID, lease: str, status: str, *, message: str,
            result: dict[str, Any] | None = None, code: str | None = None) -> bool:
    with factory() as s:
        values: dict[str, Any] = {"status": status, "finished_at": _now(), "message": safe_message(message),
                                  "result": result, "error_code": code,
                                  "error_message": safe_message(message) if status == "failed" else None,
                                  "lease_token": None}
        if status == "succeeded":
            values["progress"] = 100
        res = s.execute(update(Job).where(Job.id == job_id, Job.lease_token == lease, Job.status == "running")
                        .values(**values))
        if res.rowcount != 1:
            s.rollback()
            return False
        add_event(s, job_id, "status", message, level="error" if status == "failed" else "info",
                  progress=100 if status == "succeeded" else None,
                  data={"status": status, **({"code": code} if code else {})})
        s.commit()
        return True


def execute(runtime: JobRuntime, job_id: uuid.UUID, lease: str) -> str:
    """Run a claimed job to completion. Returns the final status (or 'lost')."""
    factory = runtime.session_factory
    stop = threading.Event()

    def heartbeat() -> None:
        while not stop.wait(runtime.settings.job_heartbeat_seconds):
            try:
                with factory() as s:
                    res = s.execute(update(Job).where(Job.id == job_id, Job.lease_token == lease)
                                    .values(heartbeat_at=_now()))
                    s.commit()
                    if res.rowcount != 1:
                        return
            except Exception:  # noqa: BLE001 - transient DB error (e.g. SQLite lock); try again next beat
                log.warning("heartbeat for job %s failed; retrying", job_id)

    hb = threading.Thread(target=heartbeat, name=f"job-hb-{job_id}", daemon=True)
    hb.start()
    cid_token = correlation_id_var.set(f"job-{job_id.hex}")
    try:
        with factory() as db:
            job = db.get(Job, job_id)
            assert job is not None
            spec = REGISTRY.get(job.type)
            if spec is None:
                _finish(factory, job_id, lease, "failed", message=f"unknown job type {job.type}", code="unknown_type")
                return "failed"
            user = db.get(User, job.created_by) if job.created_by else None
            ctx = JobContext(runtime, job, lease, db, user)
            try:
                params = spec.params.model_validate(job.params)
                result = spec.handler(ctx, params)
                db.commit()
            except JobCancelled:
                db.rollback()
                return "cancelled" if _finish(factory, job_id, lease, "cancelled", message="cancelled") else "lost"
            except LeaseLost:
                db.rollback()
                return "lost"
            except JobFailure as exc:
                db.rollback()
                ok = _finish(factory, job_id, lease, "failed", message=exc.message, code=exc.code, result=exc.result)
                return "failed" if ok else "lost"
            except Exception as exc:  # noqa: BLE001 - recorded, never fatal to the worker
                db.rollback()
                log.exception("job %s (%s) failed", job_id, job.type)
                ok = _finish(factory, job_id, lease, "failed", code="internal_error",
                             message=f"internal error ({type(exc).__name__}); see server logs")
                return "failed" if ok else "lost"
        ok = _finish(factory, job_id, lease, "succeeded", message="completed", result=result)
        return "succeeded" if ok else "lost"
    finally:
        stop.set()
        correlation_id_var.reset(cid_token)


def recover(factory: sessionmaker[Session], settings: Settings) -> list[uuid.UUID]:
    """Reconcile running jobs whose worker vanished (stale heartbeat) or that exceeded their timeout."""
    now = _now()
    changed: list[uuid.UUID] = []
    with factory() as s:
        for job in s.scalars(select(Job).where(Job.status == "running")):
            hb = _aware(job.heartbeat_at) or _aware(job.started_at) or now
            started = _aware(job.started_at) or now
            if now - hb > timedelta(seconds=settings.job_stale_after_seconds):
                code, msg = "interrupted", "worker stopped responding; the job was interrupted and can be retried"
            elif now - started > timedelta(seconds=job.timeout_seconds):
                code, msg = "timeout", f"job exceeded its {job.timeout_seconds}s timeout"
            else:
                continue
            res = s.execute(update(Job).where(Job.id == job.id, Job.lease_token == job.lease_token,
                                              Job.status == "running").values(
                status="failed", error_code=code, error_message=msg, message=msg, finished_at=now,
                lease_token=None, cancel_requested=True))
            if res.rowcount == 1:
                add_event(s, job.id, "status", msg, level="error", data={"status": "failed", "code": code})
                changed.append(job.id)
        s.commit()
    return changed


def job_out(job: Job, *, title: str | None = None) -> dict[str, Any]:
    spec = REGISTRY.get(job.type)
    return {
        "id": str(job.id), "type": job.type, "title": title or (spec.title if spec else job.type),
        "project_id": str(job.project_id) if job.project_id else None,
        "source_server_id": str(job.source_server_id) if job.source_server_id else None,
        "params": job.params, "status": job.status, "progress": job.progress, "message": job.message,
        "result": job.result, "error_code": job.error_code, "error_message": job.error_message,
        "attempts": job.attempts, "cancel_requested": job.cancel_requested,
        "retry_of": str(job.retry_of) if job.retry_of else None, "created_by": str(job.created_by) if job.created_by else None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "retryable": job.status in ("failed", "cancelled"),
    }


def event_out(ev: JobEvent) -> dict[str, Any]:
    return {"id": ev.id, "at": ev.at.isoformat() if ev.at else None, "kind": ev.kind, "level": ev.level,
            "message": ev.message, "progress": ev.progress, "data": ev.data}

"""Persistent job system: journal, typed submission, SSE progress, dedupe, cancel/retry, recovery."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import BaseModel
from sqlalchemy import select, update

from app.database.session import get_sessionmaker
from app.jobs import core
from app.jobs.runner import JobRunner
from app.models.entities import AuditLog, Job, JobEvent

from .test_api import ADMIN_PW, DEMO_FILES, client, demo, login, make_user  # noqa: F401  (fixtures)


def _sse_events(text: str) -> list[tuple[str, dict]]:
    out = []
    for block in text.strip().split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(":"))
        if "event" in lines:
            out.append((lines["event"], json.loads(lines["data"])))
    return out


def test_analysis_job_end_to_end(client, demo):  # noqa: F811
    eng, inv = demo["eng"], demo["inv"]
    r = client.post("/api/v1/jobs", headers=eng, json={"type": "compatibility.analyze",
                                                         "params": {"invocation_id": inv["id"]}})
    assert r.status_code == 202, r.text
    job = r.json()
    assert job["status"] == "succeeded" and job["progress"] == 100 and job["deduplicated"] is False
    assert job["result"]["detected"] > 0 and job["title"] == "Compatibility analysis"
    findings = client.get(f"/api/v1/projects/{demo['project']['id']}/compatibility-findings", headers=eng).json()
    assert findings["total"] == job["result"]["detected"]

    events = client.get(f"/api/v1/jobs/{job['id']}/events", headers=eng).json()["events"]
    kinds = [(e["kind"], (e["data"] or {}).get("status")) for e in events]
    assert kinds[0] == ("status", "queued") and kinds[1] == ("status", "running")
    assert ("progress", None) in kinds and kinds[-1] == ("status", "succeeded")

    # SSE: full replay then `end`; resumable after a given event id.
    with client.stream("GET", f"/api/v1/jobs/{job['id']}/stream", headers=eng) as s:
        assert s.headers["content-type"].startswith("text/event-stream")
        body = "".join(s.iter_text())
    sse = _sse_events(body)
    assert [k for k, _ in sse][-1] == "end" and sse[-1][1]["status"] == "succeeded"
    assert len([k for k, _ in sse if k != "end"]) == len(events)
    resumed = client.get(f"/api/v1/jobs/{job['id']}/stream", headers={**eng, "Last-Event-ID": str(events[-2]["id"])})
    assert [k for k, _ in _sse_events(resumed.text)] == ["status", "end"]

    listed = client.get(f"/api/v1/projects/{demo['project']['id']}/jobs", headers=eng).json()
    assert [j["id"] for j in listed] == [job["id"]]

    # Audit: submission + the operation itself, correlated to the job.
    audit = client.get(f"/api/v1/projects/{demo['project']['id']}/audit", headers=demo["admin"]).json()["items"]
    run = next(a for a in audit if a["action"] == "analysis.run")
    assert run["details"]["job_id"] == job["id"]
    assert any(a["action"] == "job.submit" for a in audit)
    with get_sessionmaker()() as s:
        cid = s.scalar(select(AuditLog.correlation_id).where(AuditLog.action == "analysis.run"))
    assert cid == f"job-{uuid.UUID(job['id']).hex}"


def test_job_submission_validation_and_rbac(client, demo):  # noqa: F811
    admin, eng, inv = demo["admin"], demo["eng"], demo["inv"]
    post = lambda h, body: client.post("/api/v1/jobs", headers=h, json=body)  # noqa: E731
    assert post(eng, {"type": "shell.exec", "params": {"cmd": "rm -rf /"}}).status_code == 422
    bad = post(eng, {"type": "compatibility.analyze", "params": {"invocation_id": inv["id"], "extra": 1}})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "validation_error"
    assert post(eng, {"type": "compatibility.analyze", "params": {"invocation_id": str(uuid.uuid4())}}).status_code == 404
    viewer = make_user(client, admin, "viewer1", "viewer")
    assert post(viewer, {"type": "compatibility.analyze", "params": {"invocation_id": inv["id"]}}).status_code == 403
    outsider = make_user(client, admin, "eng2", "migration_engineer")
    assert post(outsider, {"type": "compatibility.analyze", "params": {"invocation_id": inv["id"]}}).status_code == 404
    job = post(eng, {"type": "compatibility.analyze", "params": {"invocation_id": inv["id"]}}).json()
    assert client.get(f"/api/v1/jobs/{job['id']}", headers=outsider).status_code == 404
    assert client.get(f"/api/v1/jobs/{job['id']}/stream", headers=outsider).status_code == 404
    # The compose cross-check needs a source host; uploaded invocations are refused up front.
    r = post(eng, {"type": "compose.config_check", "params": {"invocation_id": inv["id"]}})
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_source_host"


def test_dedupe_cancel_and_retry(client, demo):  # noqa: F811
    eng, inv = demo["eng"], demo["inv"]
    runtime = client.app.state.job_runtime
    runtime.dispatch = lambda _id: None  # behave like "worker" mode: jobs stay queued
    body = {"type": "compatibility.analyze", "params": {"invocation_id": inv["id"]}}
    first = client.post("/api/v1/jobs", headers=eng, json=body).json()
    second = client.post("/api/v1/jobs", headers=eng, json=body).json()
    assert first["status"] == "queued" and second["id"] == first["id"] and second["deduplicated"] is True

    cancelled = client.post(f"/api/v1/jobs/{first['id']}/cancel", headers=eng).json()
    assert cancelled["status"] == "cancelled" and cancelled["retryable"]
    assert client.post(f"/api/v1/jobs/{first['id']}/cancel", headers=eng).status_code == 409

    retry = client.post(f"/api/v1/jobs/{first['id']}/retry", headers=eng).json()
    assert retry["retry_of"] == first["id"] and retry["status"] == "queued" and retry["id"] != first["id"]
    # A separate worker picks it up.
    runner = JobRunner(runtime, concurrency=1, poll_interval=0.05, name="test-worker")
    assert runner.run_once() == "succeeded"
    assert runner.run_once() is None
    done = client.get(f"/api/v1/jobs/{retry['id']}", headers=eng).json()
    assert done["status"] == "succeeded" and done["attempts"] == 1 and done["started_at"]
    assert client.post(f"/api/v1/jobs/{retry['id']}/retry", headers=eng).status_code == 409


# --------------------------------------------------------- core-level behaviour
class _NoParams(BaseModel):
    step: int = 0


@pytest.fixture
def test_types():
    calls: list[str] = []

    def cancel_midway(ctx: core.JobContext, p: _NoParams) -> dict:
        ctx.progress(10, "step one")
        with ctx.runtime.session_factory() as s:  # simulates POST /jobs/{id}/cancel from the API
            s.execute(update(Job).where(Job.id == ctx.job_id).values(cancel_requested=True))
            s.commit()
        calls.append("before-checkpoint")
        ctx.progress(50, "step two")
        calls.append("after-checkpoint")  # never reached
        return {}

    def boom(ctx: core.JobContext, p: _NoParams) -> dict:
        raise RuntimeError("connection string postgres://u:hunter2-secret@db/x")

    def quick(ctx: core.JobContext, p: _NoParams) -> dict:
        ctx.progress(50, "working")
        return {"ok": True, "step": p.step}

    for name, fn in (("test.cancel", cancel_midway), ("test.boom", boom), ("test.quick", quick)):
        core.REGISTRY[name] = core.JobType(name, name, _NoParams, fn, 60)
    yield calls
    for name in ("test.cancel", "test.boom", "test.quick"):
        core.REGISTRY.pop(name, None)


def _submit(runtime, type_: str, step: int = 0) -> uuid.UUID:
    with runtime.session_factory() as s:
        job, _ = core.submit(s, runtime, type_=type_, params=_NoParams(step=step), user=None, project_id=None,
                             source_server_id=None)
        return job.id


def _job(runtime, job_id) -> Job:
    with runtime.session_factory() as s:
        return s.get(Job, job_id)


def test_cancel_at_checkpoint_and_internal_error_redaction(client, test_types):  # noqa: F811
    runtime = client.app.state.job_runtime  # eager dispatch
    jid = _submit(runtime, "test.cancel")
    assert _job(runtime, jid).status == "cancelled" and test_types == ["before-checkpoint"]

    jid = _submit(runtime, "test.boom")
    job = _job(runtime, jid)
    assert job.status == "failed" and job.error_code == "internal_error"
    with runtime.session_factory() as s:
        dumped = repr(s.execute(select(Job.error_message, Job.message).where(Job.id == jid)).all()) + repr(
            list(s.scalars(select(JobEvent.message).where(JobEvent.job_id == jid))))
    assert "hunter2" not in dumped and "RuntimeError" in dumped


def test_recovery_of_interrupted_job_blocks_late_writer(client, test_types):  # noqa: F811
    runtime = client.app.state.job_runtime
    runtime.dispatch = lambda _id: None
    jid = _submit(runtime, "test.quick", step=1)
    claimed = core.claim(runtime.session_factory, "worker-a")
    assert claimed and claimed[0] == jid
    lease = claimed[1]
    old = datetime.now(timezone.utc) - timedelta(seconds=runtime.settings.job_stale_after_seconds + 5)
    with runtime.session_factory() as s:
        s.execute(update(Job).where(Job.id == jid).values(heartbeat_at=old))
        s.commit()
    assert core.recover(runtime.session_factory, runtime.settings) == [jid]
    job = _job(runtime, jid)
    assert job.status == "failed" and job.error_code == "interrupted" and job.lease_token is None
    # The lost worker finishing late cannot overwrite the reconciled state.
    assert core.execute(runtime, jid, lease) == "lost"
    assert _job(runtime, jid).status == "failed"


def test_inline_runner_threads(client, test_types):  # noqa: F811
    runtime = client.app.state.job_runtime
    runner = JobRunner(runtime, concurrency=2, poll_interval=0.05, name="inline-test")
    runtime.dispatch = runner.wake
    runner.start()
    try:
        ids = [_submit(runtime, "test.quick", step=i) for i in range(4)]
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and any(_job(runtime, i).status != "succeeded" for i in ids):
            time.sleep(0.05)
        assert [(_job(runtime, i).status, _job(runtime, i).result["step"]) for i in ids] == \
            [("succeeded", i) for i in range(4)]
    finally:
        runner.stop()

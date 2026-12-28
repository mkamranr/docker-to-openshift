"""Typed job handlers. Each validates its parameters, reports progress and records an audit entry.

Authorization happens at submission (``app/api/jobs.py``); handlers act on behalf of the submitting user.
Every operation here is read-only towards source hosts.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.audit.log import record
from app.connectors.docker_source import SourceError
from app.connectors.ssh import SSHError
from app.models.entities import ComposeInvocation, ContainerGroup, SourceServer
from app.services.analysis import NotResolvedError, analyze_invocation
from app.services.compose_check import CheckNotPossible, check_preconditions, run_compose_config_check
from app.services.discovery import discover_compose_for_group, run_discovery
from app.services.stores import SecretStore

from .core import JobContext, JobFailure, job_type


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InvocationParams(_Params):
    invocation_id: uuid.UUID


class DiscoverParams(_Params):
    source_server_id: uuid.UUID
    include_stopped: bool = False


class GroupParams(_Params):
    group_id: uuid.UUID


def _connector(ctx: JobContext, server: SourceServer):
    if not server.enabled:
        raise JobFailure("disabled", "source server is disabled")
    rt = ctx.runtime
    return rt.connector_factory(server, SecretStore(ctx.db, rt.crypto, None), rt.settings)


def _source_failure(ctx: JobContext, action: str, exc: Exception, **target: Any) -> JobFailure:
    """Roll back partial work, keep a failure audit entry, and turn the error into a job failure."""
    ctx.db.rollback()
    code = getattr(exc, "code", "source_error")
    record(ctx.db, action, user=ctx.user, result="failure", details={"code": code, "message": str(exc),
                                                                      "job_id": str(ctx.job_id)}, **target)
    ctx.db.commit()
    return JobFailure(code, str(exc))


@job_type("compatibility.analyze", title="Compatibility analysis", params=InvocationParams, timeout_seconds=600)
def analyze(ctx: JobContext, p: InvocationParams) -> dict[str, Any]:
    inv = ctx.db.get(ComposeInvocation, p.invocation_id)
    if inv is None:
        raise JobFailure("not_found", "invocation not found")
    ctx.progress(10, f"analysing invocation {inv.name}")
    try:
        summary = analyze_invocation(ctx.db, inv, user=ctx.user,
                                     target_architecture=ctx.runtime.settings.target_architecture)
    except NotResolvedError as exc:
        raise JobFailure("not_resolved", str(exc)) from exc
    record(ctx.db, "analysis.run", user=ctx.user, project_id=inv.project_id, target_type="compose_invocation",
           target_id=inv.id, details={**summary, "job_id": str(ctx.job_id)})
    return summary


@job_type("source.discover", title="Source host discovery", params=DiscoverParams, timeout_seconds=900)
def discover(ctx: JobContext, p: DiscoverParams) -> dict[str, Any]:
    server = ctx.db.get(SourceServer, p.source_server_id)
    if server is None:
        raise JobFailure("not_found", "source server not found")
    target = {"target_type": "source_server", "target_id": server.id}
    ctx.progress(5, f"connecting to {server.name}")
    try:
        with _connector(ctx, server) as conn:
            ctx.progress(20, "connected; listing and inspecting containers (read-only)")
            summary = run_discovery(ctx.db, server, conn, ctx.runtime.crypto, include_stopped=p.include_stopped)
    except (SSHError, SourceError, ValueError) as exc:
        raise _source_failure(ctx, "source_server.discover", exc, **target) from exc
    record(ctx.db, "source_server.discover", user=ctx.user, details={**summary, "job_id": str(ctx.job_id)}, **target)
    return summary


@job_type("group.discover_compose", title="Compose file discovery", params=GroupParams, timeout_seconds=900)
def discover_compose(ctx: JobContext, p: GroupParams) -> dict[str, Any]:
    g = ctx.db.get(ContainerGroup, p.group_id)
    if g is None:
        raise JobFailure("not_found", "container group not found")
    if g.source_server_id is None:
        raise JobFailure("no_source_host", "group has no source host")
    server = ctx.db.get(SourceServer, g.source_server_id)
    if server is None:
        raise JobFailure("not_found", "source server not found")
    target = {"project_id": g.project_id, "target_type": "container_group", "target_id": g.id}
    ctx.progress(5, f"connecting to {server.name}")
    try:
        with _connector(ctx, server) as conn:
            ctx.progress(20, "reading labelled Compose and env files (read-only)")
            report = discover_compose_for_group(ctx.db, g, server, conn, crypto=ctx.runtime.crypto,
                                                artifacts=ctx.runtime.artifacts, user=ctx.user)
    except (SSHError, SourceError, ValueError) as exc:
        raise _source_failure(ctx, "container_group.discover_compose", exc, **target) from exc
    record(ctx.db, "container_group.discover_compose", user=ctx.user, details={
        "job_id": str(ctx.job_id),
        "projects": [{k: pr[k] for k in ("compose_project", "status", "invocation_id")} for pr in report["projects"]],
        "files_read": [f["path"] for pr in report["projects"] for f in pr["files"] if f["status"] == "ok"]}, **target)
    return report


@job_type("compose.config_check", title="docker compose config cross-check", params=InvocationParams,
          timeout_seconds=600)
def compose_config_check(ctx: JobContext, p: InvocationParams) -> dict[str, Any]:
    inv = ctx.db.get(ComposeInvocation, p.invocation_id)
    if inv is None:
        raise JobFailure("not_found", "invocation not found")
    try:
        server = check_preconditions(ctx.db, inv)
    except CheckNotPossible as exc:
        raise JobFailure(exc.code, exc.message) from exc
    except NotResolvedError as exc:
        raise JobFailure("not_resolved", str(exc)) from exc
    target = {"project_id": inv.project_id, "target_type": "compose_invocation", "target_id": inv.id}
    ctx.progress(10, f"connecting to {server.name}")
    try:
        with _connector(ctx, server) as conn:
            ctx.progress(30, "running `docker compose config` (read-only) and comparing in memory")
            check = run_compose_config_check(ctx.db, inv, server, conn, crypto=ctx.runtime.crypto, user=ctx.user)
    except (SSHError, SourceError, ValueError) as exc:
        raise _source_failure(ctx, "compose.config_check", exc, **target) from exc
    summary = {"check_id": str(check.id), "status": check.status, "snapshot_version": check.snapshot_version,
               "compose_version": check.compose_version,
               "differing_services": (check.report or {}).get("differing_services", []),
               "unset_in_connector_environment": (check.report or {}).get("unset_in_connector_environment", [])}
    record(ctx.db, "compose.config_check", user=ctx.user, result="success" if check.status != "failed" else "failure",
           details={**summary, "job_id": str(ctx.job_id)}, **target)
    if check.status == "failed":
        ctx.db.commit()  # keep the recorded check
        raise JobFailure((check.report or {}).get("code", "compose_config_failed"),
                         (check.report or {}).get("message", "docker compose config failed"), result=summary)
    return summary

"""`docker compose config` cross-check for invocations discovered on a source host (spec §5.4)."""

from __future__ import annotations

import posixpath
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adm.schema import ApplicationModel
from app.analysis.compose_config_check import compare_with_cli
from app.connectors.docker_source import DockerSourceConnector, SourceError
from app.core.security import Crypto
from app.models.entities import ComposeConfigCheck, ComposeInvocation, SourceServer, User

from .analysis import NotResolvedError, latest_snapshot

# Connector failures that are reported as a check result rather than only as a job failure.
_RECORDED_FAILURES = {"compose_config_failed", "invalid_output", "outside_roots", "not_found", "invalid_path",
                      "invalid_argument"}


class CheckNotPossible(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def check_preconditions(db: Session, inv: ComposeInvocation) -> SourceServer:
    if inv.source_server_id is None:
        raise CheckNotPossible("no_source_host", "the cross-check needs an invocation discovered on a source host; "
                                                 "uploaded files have no host to run `docker compose config` on")
    server = db.get(SourceServer, inv.source_server_id)
    if server is None:
        raise CheckNotPossible("no_source_host", "the source host of this invocation no longer exists")
    if not server.enabled:
        raise CheckNotPossible("disabled", "the source host of this invocation is disabled")
    if latest_snapshot(db, inv.id) is None:
        raise NotResolvedError("invocation has not been resolved yet")
    return server


def run_compose_config_check(db: Session, inv: ComposeInvocation, server: SourceServer,
                             connector: DockerSourceConnector, *, crypto: Crypto, user: User | None) -> ComposeConfigCheck:
    snap = latest_snapshot(db, inv.id)
    if snap is None:
        raise NotResolvedError("invocation has not been resolved yet")
    model = ApplicationModel.model_validate(snap.adm)
    project_name = inv.project_name or (model.invocation.project_name if model.invocation else None) or ""
    project_dir = inv.project_directory or posixpath.dirname(inv.compose_files[0])
    row = ComposeConfigCheck(project_id=inv.project_id, invocation_id=inv.id, snapshot_version=snap.version,
                             source_server_id=server.id, created_by=user.id if user else None)
    try:
        cli = connector.compose_config(project_name=project_name, project_directory=project_dir,
                                       files=list(inv.compose_files), env_files=inv.env_files,
                                       profiles=list(inv.profiles or []))
    except SourceError as exc:
        if exc.code == "compose_unavailable":
            row.status, row.report = "unavailable", {"code": exc.code, "message": str(exc)}
        elif exc.code in _RECORDED_FAILURES:
            row.status, row.report = "failed", {"code": exc.code, "message": str(exc)}
        else:
            raise
        db.add(row)
        db.flush()
        return row
    try:
        report: dict[str, Any] = compare_with_cli(model, cli.config, fp_key=crypto.fingerprint_key,
                                                  unset_variables=cli.unset_variables)
    finally:
        cli.config = {}  # drop plaintext values as early as possible
    report["files"] = [{"path": p, "real_path": r} for p, r in cli.resolved_paths.items()]
    report["command"] = ["docker", "compose", "--project-name", project_name, "--project-directory", project_dir,
                         *[a for f in inv.compose_files for a in ("-f", f)],
                         *[a for e in inv.env_files or [] for a in ("--env-file", e)],
                         *[a for p in inv.profiles or [] for a in ("--profile", p)], "config", "--format", "json"]
    row.status, row.compose_version, row.report = report["status"], cli.compose_version, report
    db.add(row)
    db.flush()
    return row


def latest_check(db: Session, invocation_id: Any, snapshot_version: int | None = None) -> ComposeConfigCheck | None:
    q = select(ComposeConfigCheck).where(ComposeConfigCheck.invocation_id == invocation_id)
    if snapshot_version is not None:
        q = q.where(ComposeConfigCheck.snapshot_version == snapshot_version)
    return db.scalar(q.order_by(ComposeConfigCheck.created_at.desc()).limit(1))


def check_out(c: ComposeConfigCheck) -> dict[str, Any]:
    return {"id": str(c.id), "invocation_id": str(c.invocation_id), "snapshot_version": c.snapshot_version,
            "source_server_id": str(c.source_server_id) if c.source_server_id else None, "status": c.status,
            "compose_version": c.compose_version, "report": c.report,
            "created_at": c.created_at.isoformat() if c.created_at else None}

"""Live Docker discovery, container grouping support and Compose file discovery (spec §2.1C-E, §7A)."""

from __future__ import annotations

import json
import posixpath
import uuid
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.adm.runtime import compare_image_reference, parse_container_inspect, parse_image_inspect
from app.adm.schema import ContainerObservation, ImageObservation
from app.compose.resolver import InvocationSpec, resolve_invocation
from app.compose.sourcefs import SourceFS
from app.connectors.docker_source import DockerSourceConnector, FileRead
from app.connectors.ssh import SSHRunner, load_private_key
from app.core.config import Settings
from app.core.security import Crypto
from app.models.entities import (
    ADMSnapshot,
    ComposeInvocation,
    ContainerGroup,
    ContainerRecord,
    SourceServer,
    User,
)

from .resolution import resolve_and_persist
from .stores import ArtifactStore, SecretStore
from .uploads import IncomingFile, store_files


@contextmanager
def open_ssh_connector(server: SourceServer, secrets: SecretStore, settings: Settings) -> Iterator[DockerSourceConnector]:
    if not server.auth_secret_ref:
        raise ValueError("no SSH credential configured for this source server")
    cred = json.loads(secrets.get(server.auth_secret_ref))
    pkey = load_private_key(cred["private_key"], cred.get("passphrase"))
    runner = SSHRunner(server.host, server.port, server.username, pkey, server.host_key_fingerprint,
                       connect_timeout=settings.ssh_connect_timeout_seconds)
    with runner:
        yield DockerSourceConnector(runner, server.allowed_roots or [], use_sudo=server.use_sudo,
                                    max_file_bytes=settings.source_max_file_bytes,
                                    command_timeout=settings.ssh_command_timeout_seconds)


# --------------------------------------------------------------------- discovery
def run_discovery(db: Session, server: SourceServer, connector: DockerSourceConnector, crypto: Crypto,
                  *, include_stopped: bool) -> dict[str, Any]:
    """Read-only discovery. Replaces the server's previous (unassigned) discovery results."""
    ids = connector.list_container_ids(include_stopped=include_stopped)
    raw = connector.inspect_containers(ids) if ids else []
    observations = parse_container_inspect(
        raw, fingerprint_key=crypto.fingerprint_key, source_host=server.name,
        secret_sink=SecretStore(db, crypto, None),
    )
    image_ids = sorted({o.image_id for o in observations if o.image_id})
    image_raw, missing_images = connector.inspect_images(image_ids) if image_ids else ([], [])
    images = {i.image_id: i for i in parse_image_inspect(image_raw, source_location=server.name)}

    db.execute(delete(ContainerRecord).where(ContainerRecord.source_server_id == server.id,
                                             ContainerRecord.project_id.is_(None)))
    now = datetime.now(timezone.utc)
    for o in observations:
        obs = o.model_dump(mode="json")
        obs["image"] = images[o.image_id].model_dump(mode="json") if o.image_id in images else None
        db.add(ContainerRecord(
            project_id=None, source_server_id=server.id, container_id=o.container_id, name=o.name, state=o.state,
            image_reference=o.image_reference, image_id=o.image_id, compose_project=o.compose_project,
            compose_service=o.compose_service, observation=obs, observed_at=now,
        ))
    server.last_discovery_at = now
    db.flush()
    return {"containers": len(observations), "images": len(images), "missing_images": missing_images,
            "include_stopped": include_stopped}


def container_summary(r: ContainerRecord) -> dict[str, Any]:
    o = r.observation or {}
    image = o.get("image") or {}
    return {
        "id": str(r.id), "container_id": r.container_id, "name": r.name, "state": r.state,
        "compose_project": r.compose_project, "compose_service": r.compose_service,
        "compose_working_dir": o.get("compose_working_dir"), "compose_config_files": o.get("compose_config_files", []),
        "image_reference": r.image_reference, "image_id": r.image_id, "repo_digests": image.get("repo_digests", []),
        "ports": o.get("ports", []), "mounts": o.get("mounts", []), "networks": o.get("networks", {}),
        "restart_policy": o.get("restart_policy"), "created": o.get("created"), "started_at": o.get("started_at"),
        "command": o.get("command"), "entrypoint": o.get("entrypoint"),
        "source_host": o.get("source_host"), "observed_at": r.observed_at.isoformat(),
    }


def compose_projects(records: list[ContainerRecord]) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for r in records:
        if not r.compose_project:
            continue
        o = r.observation or {}
        g = groups.setdefault(r.compose_project, {"project": r.compose_project, "working_dirs": set(),
                                                  "config_files": [], "services": set(), "containers": []})
        if o.get("compose_working_dir"):
            g["working_dirs"].add(o["compose_working_dir"])
        for f in o.get("compose_config_files", []):
            if f not in g["config_files"]:
                g["config_files"].append(f)
        if r.compose_service:
            g["services"].add(r.compose_service)
        g["containers"].append({"id": str(r.id), "name": r.name, "service": r.compose_service, "state": r.state})
    return [{**g, "working_dirs": sorted(g["working_dirs"]), "services": sorted(g["services"]),
             "labels_consistent": len(g["working_dirs"]) <= 1} for g in groups.values()]


# ------------------------------------------------------- compose file discovery
def _read_into(connector: DockerSourceConnector, path: str, results: dict[str, FileRead]) -> None:
    if path not in results:
        results[path] = connector.read_file(path)


def discover_compose_for_group(
    db: Session,
    group: ContainerGroup,
    server: SourceServer,
    connector: DockerSourceConnector,
    *,
    crypto: Crypto,
    artifacts: ArtifactStore,
    user: User | None,
) -> dict[str, Any]:
    """Locate, read and register the Compose files behind the group's containers.

    Labels are hints: every path is verified through the restricted connector.
    Nothing is fabricated from container inspection when files are missing.
    """
    records = [db.get(ContainerRecord, uuid.UUID(i)) for i in group.container_record_ids]
    by_project: dict[str, list[ContainerRecord]] = defaultdict(list)
    unlabelled: list[str] = []
    for r in records:
        if r is None:
            continue
        if r.compose_project:
            by_project[r.compose_project].append(r)
        else:
            unlabelled.append(r.name)

    report: dict[str, Any] = {"projects": [], "unlabelled_containers": unlabelled}
    invocation_ids: list[str] = list(group.invocation_ids or [])
    for project, recs in by_project.items():
        obs = [r.observation or {} for r in recs]
        working_dirs = sorted({o["compose_working_dir"] for o in obs if o.get("compose_working_dir")})
        config_files: list[str] = []
        for o in obs:
            for f in o.get("compose_config_files", []):
                if f not in config_files:
                    config_files.append(f)
        entry: dict[str, Any] = {"compose_project": project, "working_dir": working_dirs[0] if working_dirs else None,
                                 "config_files": config_files, "files": [], "problems": [], "status": "incomplete",
                                 "invocation_id": None}
        report["projects"].append(entry)
        if len(working_dirs) != 1:
            entry["problems"].append({"code": "working_dir_label_" + ("missing" if not working_dirs else "inconsistent"),
                                      "message": f"working_dir labels: {working_dirs}"})
            continue
        if not config_files:
            entry["problems"].append({"code": "config_files_label_missing",
                                      "message": "containers carry no config_files label; upload Compose files manually"})
            continue
        working_dir = working_dirs[0]
        results: dict[str, FileRead] = {}
        for f in config_files:
            _read_into(connector, f, results)
        default_env = posixpath.join(working_dir, ".env")
        _read_into(connector, default_env, results)

        # Iteratively resolve to discover referenced env_files, using real Compose semantics.
        ok_compose = [f for f in config_files if results[f].status == "ok"]
        for _ in range(5):
            if not ok_compose:
                break
            fs = SourceFS({p: r.data for p, r in results.items() if r.status == "ok" and r.data is not None})
            resolved = resolve_invocation(fs, InvocationSpec(compose_files=ok_compose, project_directory=working_dir,
                                                             project_name=project))
            wanted = {ref.resolved_path for svc in resolved.services.values() for ref in svc.env_files
                      if ref.resolved_path and ref.resolved_path not in results}
            if not wanted:
                break
            for p in sorted(wanted):
                _read_into(connector, p, results)

        for path, r in results.items():
            entry["files"].append({"path": path, "real_path": r.real_path, "status": r.status, "message": r.message})
            if r.status != "ok" and not (path == default_env and r.status == "not_found"):
                entry["problems"].append({"code": f"file_{r.status}", "path": path, "message": r.message})

        incoming = [IncomingFile(p, r.data) for p, r in results.items() if r.status == "ok" and r.data is not None]
        if incoming:
            created, _ = store_files(db, project_id=group.project_id, files=incoming, artifacts=artifacts, user=user,
                                     origin="source_server", origin_detail=server.name)
            for row in created:
                row.role = "compose" if row.path in config_files else "env"
        if not ok_compose:
            entry["problems"].append({"code": "no_compose_files_readable",
                                      "message": "none of the labelled Compose files could be read"})
            continue
        inv = ComposeInvocation(project_id=group.project_id, name=f"{server.name}:{project}", compose_files=ok_compose,
                                project_directory=working_dir, env_files=None, profiles=[], project_name=project,
                                overrides={}, sensitivity_overrides={}, source_server_id=server.id)
        db.add(inv)
        db.flush()
        snapshot = resolve_and_persist(db, inv, crypto=crypto, artifacts=artifacts, user=user)
        invocation_ids.append(str(inv.id))
        entry["invocation_id"] = str(inv.id)
        entry["snapshot_version"] = snapshot.version
        entry["status"] = "complete" if not entry["problems"] else "incomplete"

    group.invocation_ids = invocation_ids
    group.compose_projects = sorted(by_project)
    db.flush()
    report["image_comparison"] = image_comparison(db, group)
    return report


# ------------------------------------------------------------ image comparison
_STATUS_NOTES = {
    "match": "declared reference resolves to the running image",
    "mismatch_requires_confirmation": "declared reference differs from the running image; choose the intended artifact",
    "build_without_image_reference": "Compose uses build: without image:; the observed runtime image will be preserved, never rebuilt",
    "no_compose_service": "container is not associated with a resolved Compose service",
}


def image_comparison(db: Session, group: ContainerGroup) -> list[dict[str, Any]]:
    """Compose-declared image vs runtime image for each grouped container (spec §2.1E)."""
    declared_by_service: dict[tuple[str, str], dict[str, Any]] = {}
    for inv_id in group.invocation_ids or []:
        inv = db.get(ComposeInvocation, uuid.UUID(inv_id))
        snap = db.scalar(select(ADMSnapshot).where(ADMSnapshot.invocation_id == uuid.UUID(inv_id))
                         .order_by(ADMSnapshot.version.desc()).limit(1))
        if inv is None or snap is None:
            continue
        adm_project = (snap.adm.get("invocation") or {}).get("project_name") or inv.project_name or ""
        for name, svc in snap.adm.get("services", {}).items():
            declared_by_service[(adm_project, name)] = svc.get("image", {})

    rows = []
    for rid in group.container_record_ids or []:
        r = db.get(ContainerRecord, uuid.UUID(rid))
        if r is None:
            continue
        o = dict(r.observation or {})
        image_obs = o.pop("image", None)
        container = ContainerObservation.model_validate(o)
        images = [ImageObservation.model_validate(image_obs)] if image_obs else []
        declared = declared_by_service.get((r.compose_project or "", r.compose_service or ""))
        ref: str | None = None
        if declared is None:
            status = "no_compose_service"
        else:
            ref = declared.get("declared_reference")
            if not ref and declared.get("has_build"):
                status = "build_without_image_reference"
            else:
                cmp = compare_image_reference(ref, container, images)
                status = "match" if cmp.matches_declared else "mismatch_requires_confirmation"
        note = _STATUS_NOTES[status]
        if not images:
            note += " — no local image found for the runtime image ID: image-preserving transfer is blocked"
        rows.append({
            "container": r.name, "compose_project": r.compose_project, "service": r.compose_service,
            "declared_reference": ref, "runtime_reference": container.image_reference,
            "runtime_image_id": container.image_id,
            "repo_tags": images[0].repo_tags if images else [], "repo_digests": images[0].repo_digests if images else [],
            "local_image_available": bool(images), "status": status, "note": note,
        })
    return rows

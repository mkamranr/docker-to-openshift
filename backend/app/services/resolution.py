"""Resolve a stored Compose invocation and persist an immutable ADM snapshot."""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.adm.builder import ADMBuilder
from app.adm.runtime_model import SecretAccess, build_runtime_model
from app.adm.schema import ApplicationModel, EnvironmentVariable
from app.compose.resolver import InvocationSpec, resolve_invocation
from app.compose.sourcefs import SourceFS
from app.core.redaction import fingerprint
from app.core.security import Crypto
from app.models.entities import (
    ADMSnapshot,
    ComposeInvocation,
    ContainerRecord,
    EnvironmentDefinition,
    ServiceRecord,
    SourceFile,
    User,
)

from .stores import ArtifactStore, SecretStore


def build_source_fs(db: Session, project_id: uuid.UUID, artifacts: ArtifactStore) -> tuple[SourceFS, dict[str, SourceFile]]:
    rows = db.scalars(
        select(SourceFile).where(SourceFile.project_id == project_id, SourceFile.is_current.is_(True))
    ).all()
    by_path = {r.path: r for r in rows}
    return SourceFS({p: artifacts.get(r.sha256) for p, r in by_path.items()}), by_path


def invocation_spec(inv: ComposeInvocation, secrets: SecretStore) -> InvocationSpec:
    overrides: dict[str, str] = {}
    for name, entry in (inv.overrides or {}).items():
        if "secret_ref" in entry:
            overrides[name] = secrets.get(entry["secret_ref"])
        else:
            overrides[name] = str(entry.get("value", ""))
    return InvocationSpec(
        compose_files=list(inv.compose_files),
        project_directory=inv.project_directory,
        env_files=list(inv.env_files) if inv.env_files is not None else None,
        profiles=list(inv.profiles or []),
        project_name=inv.project_name,
        overrides=overrides,
    )


def resolve_and_persist(
    db: Session, inv: ComposeInvocation, *, crypto: Crypto, artifacts: ArtifactStore, user: User | None
) -> ADMSnapshot:
    secrets = SecretStore(db, crypto, inv.project_id)
    if inv.origin == "runtime":
        model, source_file_ids = _runtime_model(db, inv, secrets, crypto), []
    else:
        fs, files = build_source_fs(db, inv.project_id, artifacts)
        spec = invocation_spec(inv, secrets)
        resolved = resolve_invocation(fs, spec)
        model = ADMBuilder(secrets, crypto.fingerprint_key, inv.sensitivity_overrides or {}).build(
            resolved, fs, spec, invocation_name=inv.name, project_id=str(inv.project_id)
        )
        source_file_ids = [str(files[p].id) for p in resolved.files_read if p in files]
    version = (db.scalar(select(func.max(ADMSnapshot.version)).where(ADMSnapshot.invocation_id == inv.id)) or 0) + 1
    snapshot = ADMSnapshot(
        project_id=inv.project_id,
        invocation_id=inv.id,
        version=version,
        schema_version=model.schema_version,
        source_file_ids=source_file_ids,
        adm=model.model_dump(mode="json"),
        finding_counts=dict(Counter(f.severity for f in model.findings)),
        created_by=user.id if user else None,
    )
    db.add(snapshot)
    db.flush()
    _persist_definitions(db, inv, snapshot, model)
    return snapshot


class RuntimeSourceMissing(Exception):
    """A container listed by a runtime invocation is no longer in the project."""


def _runtime_model(db: Session, inv: ComposeInvocation, secrets: SecretStore, crypto: Crypto) -> ApplicationModel:
    ids = [uuid.UUID(i) for i in inv.runtime_container_ids or []]
    rows = {r.id: r for r in db.scalars(select(ContainerRecord).where(
        ContainerRecord.id.in_(ids), ContainerRecord.project_id == inv.project_id))}
    if not ids or len(rows) != len(ids):
        raise RuntimeSourceMissing("containers of this runtime invocation are missing from the project")
    return build_runtime_model(
        [(rows[i].name, rows[i].observation or {}) for i in ids], app_name=inv.project_name or inv.name,
        invocation_name=inv.name, project_id=str(inv.project_id), secrets=SecretAccess(secrets.put, secrets.get),
        fingerprint_key=crypto.fingerprint_key, sensitivity_overrides=inv.sensitivity_overrides or {})


def _persist_definitions(db: Session, inv: ComposeInvocation, snapshot: ADMSnapshot, model: ApplicationModel) -> None:
    def add_var(var: EnvironmentVariable, service: ServiceRecord | None) -> None:
        rows: list[EnvironmentDefinition] = []
        for i, d in enumerate(var.definitions):
            rows.append(
                EnvironmentDefinition(
                    id=uuid.uuid4(),
                    project_id=inv.project_id,
                    snapshot_id=snapshot.id,
                    compose_invocation_id=inv.id,
                    service_id=service.id if service else None,
                    service_name=service.name if service else None,
                    variable_name=d.variable_name,
                    scope=d.scope,
                    source_type=d.source_type,
                    source_file=d.source_file,
                    source_line=d.source_line,
                    value_reference=None if d.is_sensitive else d.resolved_value,
                    raw_value=None if d.is_sensitive else d.raw_value,
                    protected_value_reference=d.secret_ref,
                    fingerprint=d.fingerprint,
                    is_sensitive=d.is_sensitive,
                    sensitivity_source="user" if _override_key(service, inv, var.name) in (inv.sensitivity_overrides or {}) else "auto",
                    is_interpolation=d.is_interpolation,
                    is_effective=(i == var.effective_index),
                    resolution_status=d.resolution_status,
                    variable_status=var.status,
                    precedence=d.precedence,
                    precedence_metadata={"references": d.references, "note": d.note, "order": i},
                )
            )
        if var.effective_index is not None:
            winner = rows[var.effective_index]
            for i, r in enumerate(rows):
                if i != var.effective_index:
                    r.overridden_by_definition_id = winner.id
        db.add_all(rows)

    if model.invocation:
        for var in model.invocation.interpolation_environment.values():
            add_var(var, None)
    for svc in model.services.values():
        rec = ServiceRecord(
            snapshot_id=snapshot.id, project_id=inv.project_id, invocation_id=inv.id, name=svc.name,
            enabled=svc.enabled, declared_image=svc.image.declared_reference, has_build=svc.image.has_build,
        )
        db.add(rec)
        db.flush()
        for var in svc.environment.values():
            add_var(var, rec)
    db.flush()


def _override_key(service: ServiceRecord | None, inv: ComposeInvocation, name: str) -> str:
    return f"service/{service.name}|{name}" if service else f"invocation/{inv.name}|{name}"


def scrub_plaintext(db: Session, inv: ComposeInvocation, service_name: str | None, variable: str,
                    secrets: SecretStore) -> int:
    """After a user marks a variable sensitive, remove plaintext from earlier snapshots.

    Values are moved into the secret store; ADM JSON in older snapshots is
    scrubbed in place (an audited security exception to snapshot immutability).
    """
    q = select(EnvironmentDefinition).where(
        EnvironmentDefinition.compose_invocation_id == inv.id,
        EnvironmentDefinition.variable_name == variable,
        EnvironmentDefinition.is_sensitive.is_(False),
    )
    q = q.where(EnvironmentDefinition.service_name == service_name) if service_name else q.where(
        EnvironmentDefinition.service_name.is_(None)
    )
    count = 0
    for row in db.scalars(q):
        if row.value_reference is not None:
            row.protected_value_reference = secrets.put(f"scrub/{service_name}/{variable}", row.value_reference)
            row.fingerprint = fingerprint(row.value_reference, secrets.crypto.fingerprint_key)
        row.value_reference = None
        row.raw_value = None
        row.is_sensitive = True
        row.sensitivity_source = "user"
        count += 1
    for snap in db.scalars(select(ADMSnapshot).where(ADMSnapshot.invocation_id == inv.id)):
        adm: dict[str, Any] = dict(snap.adm)
        if service_name:
            var = (adm.get("services", {}).get(service_name, {}).get("environment", {}) or {}).get(variable)
        else:
            var = ((adm.get("invocation") or {}).get("interpolation_environment") or {}).get(variable)
        if var:
            var["is_sensitive"] = True
            for d in var.get("definitions", []):
                d["raw_value"] = None
                d["resolved_value"] = None
                d["is_sensitive"] = True
            snap.adm = adm
            flag_modified(snap, "adm")
    return count

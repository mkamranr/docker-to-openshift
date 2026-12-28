"""Migration lifecycle service (spec §14): evidence gates, planning and manifest generation.

Gates are evaluated from persisted evidence only (resolved snapshot, analysis run, environment
approval, open findings, plan validity), so the state cannot be advanced by a UI action alone.
"""

from __future__ import annotations

import difflib
import gzip
import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.adm.schema import ApplicationModel
from app.core.security import Crypto
from app.migration import state as sm
from app.migration.k8s import dns_label
from app.migration.package import PackageInput, build_package
from app.migration.plan import MigrationPlan, RegistryMapping, validate_plan
from app.migration.planner import build_plan
from app.migration.renderer import EnvEntry, RenderResult, render
from app.migration.validate import Runner, validate_manifests
from app.models.entities import (
    ADMSnapshot, ComposeInvocation, EnvironmentDefinition, ManifestSet, Migration, MigrationFinding, SecretValue,
    TargetEnvOverride, User,
)
from app.services.analysis import OPEN, finding_out, latest_snapshot

BLOCKING_SEVERITIES = ("critical", "high")
# Entered only by an explicit action that re-checks the content: `generate` re-renders and compares the
# digest (environment overrides change content without a plan revision), `validate` runs the validator.
# refresh() only applies regressions for these states.
EXPLICIT_ONLY = ("MANIFESTS_GENERATED", "VALIDATED")


class MigrationError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _actor(user: User | None) -> str | None:
    return user.username if user else None


def pinned_snapshot(db: Session, m: Migration) -> ADMSnapshot | None:
    if m.snapshot_version is None:
        return None
    return db.scalar(select(ADMSnapshot).where(ADMSnapshot.invocation_id == m.invocation_id,
                                               ADMSnapshot.version == m.snapshot_version))


def blocking_findings(db: Session, m: Migration) -> list[MigrationFinding]:
    return list(db.scalars(select(MigrationFinding).where(
        MigrationFinding.invocation_id == m.invocation_id, MigrationFinding.detected.is_(True),
        MigrationFinding.status == OPEN, MigrationFinding.severity.in_(BLOCKING_SEVERITIES))))


def plan_validation(m: Migration) -> dict[str, list] | None:
    if not m.plan:
        return None
    try:
        return validate_plan(MigrationPlan.model_validate(m.plan))
    except Exception as exc:  # noqa: BLE001 - a stored plan from an older schema
        return {"errors": [{"service": None, "field": "plan", "message": f"stored plan is invalid: {exc}"}],
                "warnings": []}


def gates(db: Session, m: Migration) -> list[dict[str, Any]]:
    """Evidence for each automatically evaluated step; drives refresh() and the UI checklist."""
    inv = db.get(ComposeInvocation, m.invocation_id)
    latest = latest_snapshot(db, m.invocation_id)
    pinned = m.snapshot_version
    analyzed = inv is not None and pinned is not None and inv.analyzed_snapshot_version == pinned
    approved = inv is not None and inv.approval_status == "approved"
    blocking = blocking_findings(db, m)
    validation = plan_validation(m)
    plan_errors = len(validation["errors"]) if validation else None
    plan_msg = "; ".join(filter(None, [
        f"{len(blocking)} open critical/high finding(s) need a decision" if blocking else None,
        "create a migration plan" if plan_errors is None else None,
        f"plan has {plan_errors} error(s)" if plan_errors else None,
    ]))
    return [
        {"state": "SOURCE_IMPORTED", "ok": latest is not None,
         "message": (f"snapshot v{pinned or latest.version} pinned" if latest is not None
                     else "resolve the Compose invocation first")},
        {"state": "SOURCE_ANALYZED", "ok": analyzed,
         "message": "compatibility analysis ran on the pinned snapshot" if analyzed
         else "run the compatibility analysis for the pinned snapshot"},
        {"state": "CONFIGURATION_REVIEW", "ok": True, "message": "configuration review"},
        {"state": "COMPATIBILITY_REVIEW", "ok": approved,
         "message": "environment configuration approved" if approved
         else "environment configuration must be validated and approved by a reviewer"},
        {"state": "PLAN_READY", "ok": not blocking and plan_errors == 0,
         "message": plan_msg or "plan is valid and no blocking findings are open"},
        *_manifest_gates(db, m),
    ]


def is_current(m: Migration, ms: ManifestSet | None) -> bool:
    """The manifest set was rendered from the migration's current plan revision and pinned snapshot."""
    return bool(ms is not None and ms.plan_revision == m.plan_revision and ms.snapshot_version == m.snapshot_version)


def _manifest_gates(db: Session, m: Migration) -> list[dict[str, Any]]:
    ms = latest_manifest_set(db, m.id)
    current = is_current(m, ms)
    report = ms.validation if ms is not None and current else None
    if ms is None or not current:
        vmsg = "generate manifests for the current plan first"
    elif report is None:
        vmsg = f"validate manifest set v{ms.version}"
    elif report.get("passed"):
        vmsg = f"manifest set v{ms.version} passed validation ({report['summary']['warnings']} warning(s))"
    else:
        vmsg = f"manifest set v{ms.version} has {report['summary']['errors']} validation error(s)"
    return [
        {"state": "MANIFESTS_GENERATED", "ok": current,
         "message": f"manifest set v{ms.version} matches the plan and snapshot" if current and ms is not None
         else "generate manifests for the current plan"},
        {"state": "VALIDATED", "ok": bool(report and report.get("passed")), "message": vmsg},
    ]


def refresh(db: Session, m: Migration, user: User | None) -> list[dict[str, Any]]:
    """Apply evidence regressions, then advance through every automatic gate that passes."""
    actor = _actor(user)
    if m.state in sm.TERMINAL or m.state not in sm.PLANNING:
        return gates(db, m)  # BLOCKED waits for rebase; execution states are driven by later phases
    latest = latest_snapshot(db, m.invocation_id)
    if m.snapshot_version is not None and latest is not None and latest.version > m.snapshot_version:
        reason = (f"snapshot v{latest.version} supersedes the pinned v{m.snapshot_version}; "
                  "rebase the migration to continue")
        sm.transition(m, "BLOCKED", actor=actor, reason=reason)
        m.blocked_reason = reason
        _close_approval(m, actor, "withdrawn", reason)
        return gates(db, m)
    g = {x["state"]: x for x in gates(db, m)}
    r = sm.rank(m.state)
    if r >= sm.rank("COMPATIBILITY_REVIEW") and not g["COMPATIBILITY_REVIEW"]["ok"]:
        sm.transition(m, "CONFIGURATION_REVIEW", actor=actor, reason=g["COMPATIBILITY_REVIEW"]["message"])
    elif r >= sm.rank("PLAN_READY") and not g["PLAN_READY"]["ok"]:
        sm.transition(m, "COMPATIBILITY_REVIEW", actor=actor, reason=g["PLAN_READY"]["message"])
    elif r >= sm.rank("VALIDATED") and not g["VALIDATED"]["ok"]:
        sm.transition(m, "MANIFESTS_GENERATED", actor=actor, reason=g["VALIDATED"]["message"])
    if m.state not in ("AWAITING_APPROVAL",):
        _close_approval(m, actor, "withdrawn", f"evidence changed (state {m.state})")
    while True:
        nxt = sm.FORWARD[sm.rank(m.state) + 1]
        gate = g.get(nxt)
        if gate is None or not gate["ok"] or nxt in EXPLICIT_ONLY:
            break
        if nxt == "SOURCE_IMPORTED" and m.snapshot_version is None:
            m.snapshot_version = latest.version  # type: ignore[union-attr]
            gate = {x["state"]: x for x in gates(db, m)}[nxt]
        sm.transition(m, nxt, actor=actor, reason=gate["message"])
        g = {x["state"]: x for x in gates(db, m)}
    return gates(db, m)


def rebase(db: Session, m: Migration, user: User | None) -> None:
    latest = latest_snapshot(db, m.invocation_id)
    if m.state != "BLOCKED" or latest is None:
        raise MigrationError(409, "invalid_state", "only a blocked migration with a resolved snapshot can be rebased")
    old = m.snapshot_version
    m.snapshot_version = latest.version
    sm.transition(m, "SOURCE_IMPORTED", actor=_actor(user), reason=f"rebased from snapshot v{old} to v{latest.version}")
    refresh(db, m, user)


def cancel(db: Session, m: Migration, user: User, reason: str) -> None:
    try:
        sm.transition(m, "CANCELLED", actor=_actor(user), reason=reason)
    except sm.TransitionError as exc:
        raise MigrationError(409, "invalid_state", str(exc)) from exc


def _model(db: Session, m: Migration) -> tuple[ADMSnapshot, ApplicationModel]:
    snap = pinned_snapshot(db, m)
    if snap is None:
        raise MigrationError(409, "not_resolved", "the migration has no pinned snapshot yet")
    return snap, ApplicationModel.model_validate(snap.adm)


def _require_planning(m: Migration) -> None:
    if m.state not in sm.PLANNING or m.state == "DRAFT":
        raise MigrationError(409, "invalid_state", f"the plan cannot be changed in state {m.state}")


def create_default_plan(db: Session, m: Migration, user: User, *, mappings: list[RegistryMapping] | None,
                        reset: bool) -> MigrationPlan:
    _require_planning(m)
    if m.plan and not reset:
        raise MigrationError(409, "plan_exists", "a plan already exists; edit it, or regenerate with reset=true")
    _, model = _model(db, m)
    inv = db.get(ComposeInvocation, m.invocation_id)
    if mappings is None and m.plan:
        mappings = MigrationPlan.model_validate(m.plan).registry_mappings
    plan = build_plan(model, namespace=m.target_namespace or dns_label(m.name), mappings=mappings,
                      baselines=inv.runtime_baselines if inv else None)
    _store_plan(db, m, plan, user, reason="plan regenerated" if reset else "default plan generated")
    return plan


def save_plan(db: Session, m: Migration, plan: MigrationPlan, user: User) -> None:
    _require_planning(m)
    if not m.plan:
        raise MigrationError(409, "no_plan", "generate the default plan first")
    _, model = _model(db, m)
    if set(plan.services) != set(model.services):
        raise MigrationError(422, "invalid_plan", "plan services must match the services of the pinned snapshot")
    _store_plan(db, m, plan, user, reason="plan edited")


def _store_plan(db: Session, m: Migration, plan: MigrationPlan, user: User, *, reason: str) -> None:
    m.plan = plan.model_dump(mode="json")
    m.plan_revision = (m.plan_revision or 0) + 1
    m.target_namespace = plan.namespace
    if sm.rank(m.state) >= sm.rank("PLAN_READY"):
        sm.transition(m, "COMPATIBILITY_REVIEW", actor=_actor(user),
                      reason=f"{reason}; manifests must be regenerated"
                      if sm.rank(m.state) > sm.rank("PLAN_READY") else reason)
    refresh(db, m, user)


# ------------------------------------------------------------------ rendering
def environment_entries(db: Session, m: Migration, snap: ADMSnapshot) -> dict[str, list[EnvEntry]]:
    defs = list(db.scalars(select(EnvironmentDefinition).where(
        EnvironmentDefinition.snapshot_id == snap.id, EnvironmentDefinition.service_name.is_not(None))))
    # Same selection as the `by_service` view: pass-through variables (`- NAME`, `${NAME}`) carry
    # is_interpolation=True but belong to the service; interpolation-only variables have no service.
    overrides = {(o.service_name, o.variable_name): o for o in db.scalars(
        select(TargetEnvOverride).where(TargetEnvOverride.invocation_id == m.invocation_id))}
    per: dict[tuple[str, str], list[EnvironmentDefinition]] = defaultdict(list)
    for d in defs:
        per[(d.service_name, d.variable_name)].append(d)  # type: ignore[index]
    out: dict[str, list[EnvEntry]] = defaultdict(list)
    for (service, name), ds in sorted(per.items()):
        eff = next((d for d in ds if d.is_effective), None)
        sensitive = any(d.is_sensitive for d in ds)
        value = eff.value_reference if eff is not None and not eff.is_sensitive else None
        unresolved = eff is None or eff.variable_status in ("unresolved", "error") or (value is None and not sensitive)
        out[service].append(_entry(name, overrides.pop((service, name), None), sensitive, value, unresolved))
    for (service, name), o in sorted(overrides.items()):  # target-only variables added by the reviewer
        out[service].append(_entry(name, o, False, None, True))
    return dict(out)


def _entry(name: str, o: TargetEnvOverride | None, sensitive: bool, value: str | None, unresolved: bool) -> EnvEntry:
    if o is None:
        if sensitive:
            return EnvEntry(name=name, target="secret")
        return EnvEntry(name=name, target="configmap", value=value, unresolved=unresolved)
    kind = o.target_kind
    if kind == "omit":
        return EnvEntry(name=name, target="omit", reason=o.reason)
    if kind in ("existing_secret", "existing_configmap"):
        return EnvEntry(name=name, target=kind, reference_name=o.reference_name, reference_key=o.reference_key)
    if kind == "secret" or o.protected_value_reference:
        return EnvEntry(name=name, target="secret")
    if o.value is not None:  # configmap/override with an explicit non-sensitive target value
        return EnvEntry(name=name, target="configmap", value=o.value)
    if sensitive:  # configmap requested for a sensitive value without a replacement: never write it in plaintext
        return EnvEntry(name=name, target="secret")
    return EnvEntry(name=name, target="configmap", value=value, unresolved=unresolved)


def render_migration(db: Session, m: Migration) -> RenderResult:
    snap, model = _model(db, m)
    if not m.plan:
        raise MigrationError(409, "no_plan", "the migration has no plan")
    plan = MigrationPlan.model_validate(m.plan)
    inv = db.get(ComposeInvocation, m.invocation_id)
    metadata = {
        "migration": {"id": str(m.id), "name": m.name, "plan_revision": m.plan_revision},
        "source": {"project_id": str(m.project_id), "invocation": inv.name if inv else None,
                   "compose_project": model.invocation.project_name if model.invocation else None,
                   "snapshot_version": snap.version, "adm_schema": model.schema_version,
                   "compose_files": [{"path": f.path, "sha256": f.sha256}
                                     for f in (model.invocation.compose_files if model.invocation else [])]},
        "target": {"cluster": m.target_cluster},
    }
    return render(plan, environment_entries(db, m, snap), metadata)


def generate(db: Session, m: Migration, user: User) -> tuple[ManifestSet, bool]:
    """Render and store a new manifest version; returns (set, created). Unchanged output reuses the latest set."""
    refresh(db, m, user)
    allowed = sm.PLANNING[sm.PLANNING.index("PLAN_READY"):]
    if m.state not in allowed:
        hint = next((x["message"] for x in gates(db, m) if not x["ok"]), m.blocked_reason or "")
        raise MigrationError(409, "invalid_state", f"manifests cannot be generated in state {m.state}: {hint}")
    result = render_migration(db, m)
    latest = latest_manifest_set(db, m.id)
    if latest is not None and latest.digest == result.digest:
        if m.state == "PLAN_READY":
            sm.transition(m, "MANIFESTS_GENERATED", actor=_actor(user),
                          reason=f"manifest set v{latest.version} is current")
        return latest, False
    version = (db.scalar(select(func.max(ManifestSet.version)).where(ManifestSet.migration_id == m.id)) or 0) + 1
    ms = ManifestSet(migration_id=m.id, version=version, snapshot_version=m.snapshot_version,
                     plan_revision=m.plan_revision, digest=result.digest, files=result.files,
                     warnings=result.warnings, created_by=user.id)
    db.add(ms)
    if m.state != "MANIFESTS_GENERATED":
        sm.transition(m, "MANIFESTS_GENERATED", actor=_actor(user), reason=f"manifest set v{version} generated")
    _close_approval(m, _actor(user), "withdrawn", f"superseded by manifest set v{version}")
    return ms, True


def latest_manifest_set(db: Session, migration_id: uuid.UUID) -> ManifestSet | None:
    return db.scalar(select(ManifestSet).where(ManifestSet.migration_id == migration_id)
                     .order_by(ManifestSet.version.desc()).limit(1))


def manifest_diff(old: ManifestSet, new: ManifestSet) -> list[dict[str, Any]]:
    out = []
    for path in sorted(set(old.files) | set(new.files)):
        a, b = old.files.get(path), new.files.get(path)
        if a == b:
            continue
        status = "added" if a is None else "removed" if b is None else "changed"
        diff = "".join(difflib.unified_diff((a or "").splitlines(keepends=True), (b or "").splitlines(keepends=True),
                                            fromfile=f"v{old.version}/{path}", tofile=f"v{new.version}/{path}"))
        out.append({"path": path, "status": status, "diff": diff})
    return out


def manifest_out(ms: ManifestSet, *, files: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"id": str(ms.id), "version": ms.version, "snapshot_version": ms.snapshot_version,
                           "plan_revision": ms.plan_revision, "digest": ms.digest, "warnings": ms.warnings,
                           "file_count": len(ms.files), "paths": sorted(ms.files),
                           "created_at": ms.created_at.isoformat() if ms.created_at else None}
    out["validation_summary"] = None if ms.validation is None else {
        "passed": ms.validation.get("passed"), **(ms.validation.get("summary") or {})}
    if files:
        out["files"] = ms.files
    return out


def migration_out(db: Session, m: Migration) -> dict[str, Any]:
    inv = db.get(ComposeInvocation, m.invocation_id)
    latest = latest_snapshot(db, m.invocation_id)
    ms = latest_manifest_set(db, m.id)
    return {
        "id": str(m.id), "project_id": str(m.project_id), "invocation_id": str(m.invocation_id),
        "invocation_name": inv.name if inv else None, "name": m.name, "state": m.state,
        "snapshot_version": m.snapshot_version, "latest_snapshot_version": latest.version if latest else None,
        "target_cluster": m.target_cluster, "target_namespace": m.target_namespace,
        "plan_revision": m.plan_revision, "has_plan": bool(m.plan), "blocked_reason": m.blocked_reason,
        "latest_manifest_version": ms.version if ms else None,
        "manifests_current": is_current(m, ms),
        "latest_validation": None if ms is None or ms.validation is None else {
            "manifest_version": ms.version, "passed": ms.validation.get("passed"),
            "summary": ms.validation.get("summary"),
            "validated_at": ms.validated_at.isoformat() if ms.validated_at else None},
        "approval": None if not m.approval else {k: v for k, v in m.approval.items() if k != "submitted_by_id"},
        "state_history": m.state_history or [], "gates": gates(db, m),
        "created_at": m.created_at.isoformat() if m.created_at else None,
        "updated_at": m.updated_at.isoformat() if m.updated_at else None,
    }


# ------------------------------------------------------------------ validation and approval
VALIDATABLE = ("MANIFESTS_GENERATED", "VALIDATED", "AWAITING_APPROVAL")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _current_set(db: Session, m: Migration) -> ManifestSet:
    ms = latest_manifest_set(db, m.id)
    if ms is None or not is_current(m, ms):
        raise MigrationError(409, "manifests_stale", "generate manifests for the current plan and snapshot first")
    return ms


def validate(db: Session, m: Migration, user: User, *, kubeconform: dict[str, Any] | None = None,
             runner: Runner | None = None) -> tuple[ManifestSet, dict[str, Any]]:
    """Validate the current manifest set offline; passing advances to VALIDATED, failing regresses from it."""
    refresh(db, m, user)
    if m.state not in VALIDATABLE:
        hint = next((x["message"] for x in gates(db, m) if not x["ok"]), m.blocked_reason or "")
        raise MigrationError(409, "invalid_state", f"manifests cannot be validated in state {m.state}: {hint}")
    ms = _current_set(db, m)
    plan = MigrationPlan.model_validate(m.plan)
    report = validate_manifests(ms.files, namespace=plan.namespace, kubeconform=kubeconform, runner=runner)
    ms.validation = report
    ms.validated_at = datetime.now(timezone.utc)
    ms.validated_by = user.id
    db.flush()
    actor = _actor(user)
    if report["passed"] and m.state == "MANIFESTS_GENERATED":
        sm.transition(m, "VALIDATED", actor=actor, reason=f"manifest set v{ms.version} passed validation")
    elif not report["passed"] and sm.rank(m.state) >= sm.rank("VALIDATED"):
        sm.transition(m, "MANIFESTS_GENERATED", actor=actor,
                      reason=f"manifest set v{ms.version} failed validation ({report['summary']['errors']} error(s))")
        _close_approval(m, actor, "withdrawn", "validation failed")
    return ms, report


def _close_approval(m: Migration, actor: str | None, decision: str, reason: str) -> None:
    if m.approval and m.approval.get("decision") is None:
        m.approval = {**m.approval, "decision": decision, "decided_by": actor, "decided_at": _now(), "reason": reason}


def submit_for_approval(db: Session, m: Migration, user: User, comment: str | None) -> None:
    refresh(db, m, user)
    if m.state != "VALIDATED":
        raise MigrationError(409, "invalid_state", f"only a validated migration can be submitted (state {m.state})")
    ms = _current_set(db, m)
    m.approval = {"submitted_by": user.username, "submitted_by_id": str(user.id), "submitted_at": _now(),
                  "manifest_version": ms.version, "digest": ms.digest, "comment": comment,
                  "decision": None, "decided_by": None, "decided_at": None, "reason": None}
    sm.transition(m, "AWAITING_APPROVAL", actor=_actor(user),
                  reason=f"manifest set v{ms.version} submitted for approval")


def decide(db: Session, m: Migration, user: User, *, approve: bool, reason: str) -> None:
    """Reviewer decision. Four-eyes: the submitter cannot approve their own request."""
    before = m.state
    refresh(db, m, user)
    if m.state != "AWAITING_APPROVAL":
        changed = f"; evidence changed since submission (was {before})" if before != m.state else ""
        raise MigrationError(409, "invalid_state", f"no approval is pending (state {m.state}{changed})")
    approval = m.approval or {}
    ms = _current_set(db, m)
    if ms.digest != approval.get("digest"):
        raise MigrationError(409, "manifests_changed", "the manifests changed after submission; resubmit")
    if approve and approval.get("submitted_by_id") == str(user.id):
        raise MigrationError(403, "separation_of_duties", "the submitter cannot approve their own migration")
    m.approval = {**approval, "decision": "approved" if approve else "rejected", "decided_by": user.username,
                  "decided_at": _now(), "reason": reason}
    sm.transition(m, "APPROVED" if approve else "VALIDATED", actor=_actor(user),
                  reason=(f"approved manifest set v{ms.version}: " if approve else "rejected: ") + reason)


def withdraw(db: Session, m: Migration, user: User, reason: str) -> None:
    if m.state != "AWAITING_APPROVAL":
        raise MigrationError(409, "invalid_state", "no approval is pending")
    _close_approval(m, _actor(user), "withdrawn", reason)
    sm.transition(m, "VALIDATED", actor=_actor(user), reason=f"approval request withdrawn: {reason}")


# ------------------------------------------------------------------ package (spec §18)
def _protected_values(db: Session, m: Migration, snap: ADMSnapshot, crypto: Crypto) -> list[str]:
    refs = set(db.scalars(select(EnvironmentDefinition.protected_value_reference).where(
        EnvironmentDefinition.snapshot_id == snap.id, EnvironmentDefinition.protected_value_reference.is_not(None))))
    refs |= set(db.scalars(select(TargetEnvOverride.protected_value_reference).where(
        TargetEnvOverride.invocation_id == m.invocation_id, TargetEnvOverride.protected_value_reference.is_not(None))))
    values = []
    for ref in refs:
        try:
            row = db.get(SecretValue, uuid.UUID(str(ref)))
        except ValueError:
            continue
        if row is not None and row.project_id in (None, m.project_id):
            values.append(crypto.decrypt(row.ciphertext).decode("utf-8", "replace"))
    return [v for v in values if len(v) >= 4]


def _json_obj(text: str | None) -> dict[str, Any]:
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def build_migration_package(db: Session, m: Migration, version: int | None, crypto: Crypto) -> tuple[bytes, str, str]:
    """Return (archive, sha256, filename) for a validated manifest set. Refuses unvalidated sets."""
    q = select(ManifestSet).where(ManifestSet.migration_id == m.id)
    ms = db.scalar(q.where(ManifestSet.version == version) if version
                   else q.order_by(ManifestSet.version.desc()).limit(1))
    if ms is None:
        raise MigrationError(404, "not_found", "no manifest set")
    if not ms.validation:
        raise MigrationError(409, "not_validated", f"validate manifest set v{ms.version} before exporting it")
    snap = db.scalar(select(ADMSnapshot).where(ADMSnapshot.invocation_id == m.invocation_id,
                                               ADMSnapshot.version == ms.snapshot_version))
    if snap is None:
        raise MigrationError(409, "not_resolved", "the snapshot of this manifest set no longer exists")
    model = ApplicationModel.model_validate(snap.adm)
    inv = db.get(ComposeInvocation, m.invocation_id)
    meta = _json_obj(ms.files.get("migration-metadata.json"))
    defs = list(db.scalars(select(EnvironmentDefinition).where(EnvironmentDefinition.snapshot_id == snap.id)
                           .order_by(EnvironmentDefinition.service_name, EnvironmentDefinition.variable_name,
                                     EnvironmentDefinition.precedence)))
    targets = {svc: {e["name"]: e for e in entries} for svc, entries in (meta.get("environment") or {}).items()}
    environment: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for d in defs:
        if d.service_name and d.is_effective:
            t = targets.get(d.service_name, {}).get(d.variable_name, {})
            environment[d.service_name].append({
                "name": d.variable_name, "sensitive": d.is_sensitive, "target": t.get("target"),
                "value": None if d.is_sensitive else d.value_reference, "status": d.variable_status,
                "source": {"type": d.source_type, "file": d.source_file, "line": d.source_line, "scope": d.scope}})
    provenance = [{"service": d.service_name, "name": d.variable_name, "scope": d.scope, "source_type": d.source_type,
                   "file": d.source_file, "line": d.source_line, "precedence": d.precedence,
                   "effective": d.is_effective, "sensitive": d.is_sensitive, "status": d.variable_status} for d in defs]
    findings = [{k: v for k, v in finding_out(f).items() if k != "history"} for f in db.scalars(
        select(MigrationFinding).where(MigrationFinding.invocation_id == m.invocation_id,
                                       MigrationFinding.detected.is_(True)).order_by(MigrationFinding.rule_id,
                                                                                     MigrationFinding.component))]
    images = [{"service": svc, "name": info.get("name"), "kind": info.get("kind"),
               "source_image": info.get("source_image"), "target_image": info.get("image")}
              for svc, info in sorted((meta.get("services") or {}).items())]
    approval = m.approval if m.approval and m.approval.get("digest") == ms.digest else None
    pkg = PackageInput(
        name=dns_label(m.name), manifest_version=ms.version, manifest_digest=ms.digest,
        created_at=ms.created_at.isoformat() if ms.created_at else "",
        migration={"id": str(m.id), "name": m.name, "state": m.state, "plan_revision": ms.plan_revision,
                   "snapshot_version": ms.snapshot_version,
                   "target": {"cluster": m.target_cluster, "namespace": meta.get("namespace")}},
        files=ms.files, validation=ms.validation, adm=snap.adm,
        source={"project_id": str(m.project_id), "invocation": inv.name if inv else None,
                "compose_project": model.invocation.project_name if model.invocation else None,
                "snapshot_version": snap.version,
                "compose_files": [{"path": f.path, "sha256": f.sha256}
                                  for f in (model.invocation.compose_files if model.invocation else [])]},
        environment=dict(environment), provenance=provenance, images=images, findings=findings,
        approval=None if approval is None else {k: v for k, v in approval.items() if k != "submitted_by_id"})
    blob, digest, _ = build_package(pkg)
    # Last line of defence: the archive must not contain any protected value of this snapshot.
    raw = gzip.decompress(blob)
    for value in _protected_values(db, m, snap, crypto):
        if value.encode("utf-8") in raw:
            raise MigrationError(500, "secret_leak_blocked",
                                 "package export blocked: a protected value was found in the generated content")
    return blob, digest, f"migration-package-{dns_label(m.name)}-v{ms.version}.tar.gz"

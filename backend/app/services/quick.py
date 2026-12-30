"""Simple flow: discovered containers -> one namespace -> OpenShift manifests.

It orchestrates the existing building blocks (runtime ADM, compatibility analysis, planner, renderer,
offline validation) so the user sees three steps: pick containers, review one confirmation screen,
get the YAML. The detailed project view remains available for the same objects ("Advanced").

Evidence is still recorded: the confirmation is stored as the environment approval and, when blocking
findings exist, as an explicit accepted-risk decision with the user's reason, all audited by the API.
"""

from __future__ import annotations

import copy
import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import Crypto
from app.migration import state as sm
from app.adm.schema import ApplicationModel
from app.analysis.rules import RULES, _DATA_DIRS, _repo_name
from app.migration.k8s import dns_label
from app.migration.plan import MigrationPlan, Note, Probe, RoutePlan, ServicePlan, WaitFor, validate_plan
from app.migration.planner import build_plan
from app.models.entities import ComposeInvocation, ContainerRecord, Migration, MigrationFinding, Project, ProjectMember, SourceServer, User
from app.services import migrations as msvc
from app.services.analysis import ACCEPTED_RISK, OPEN, analyze_invocation, finding_out, set_status
from app.services.discovery import container_summary
from app.services.resolution import resolve_and_persist
from app.services.stores import ArtifactStore, SecretStore


INTERNAL_REGISTRY = "image-registry.openshift-image-registry.svc:5000"
# Official images that start as root and switch user themselves: they need the anyuid SCC on OpenShift.
ROOT_START_IMAGES = {"postgres", "postgis", "mysql", "mariadb", "mongo", "nginx", "httpd"}


class QuickError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _copy_container(db: Session, r: ContainerRecord, project_id: uuid.UUID, crypto: Crypto) -> ContainerRecord:
    """Snapshot a discovered container into the project, re-encrypting its secrets in the project's scope."""
    src, dst = SecretStore(db, crypto, None), SecretStore(db, crypto, project_id)
    obs = copy.deepcopy(r.observation or {})
    for key, val in (obs.get("env") or {}).items():
        if isinstance(val, dict) and val.get("secret_ref"):
            val["secret_ref"] = dst.put(f"container/{r.name}/{key}", src.get(val["secret_ref"]))
    row = ContainerRecord(project_id=project_id, source_server_id=r.source_server_id, container_id=r.container_id,
                          name=r.name, state=r.state, image_reference=r.image_reference, image_id=r.image_id,
                          compose_project=r.compose_project, compose_service=r.compose_service,
                          observation=obs, observed_at=r.observed_at)
    db.add(row)
    return row


def target_image(ref: str | None, namespace: str, registry: str) -> str | None:
    """`internal`: <internal registry>/<namespace>/<name:tag>; `source`: unchanged; else <prefix>/<name:tag>
    (`{namespace}` in the prefix is replaced by the target namespace)."""
    if not ref or registry == "source":
        return ref
    prefix = (f"{INTERNAL_REGISTRY}/{namespace}" if registry == "internal"
              else registry.rstrip("/").replace("{namespace}", namespace))
    return f"{prefix}/{ref.rsplit('/', 1)[-1]}"


DEPENDS_ON_LABEL = "com.docker.compose.depends_on"  # Compose >= 2.20: "db:service_healthy:false,cache:..."
SIZE_DATA, SIZE_CODE = "10Gi", "1Gi"
_HTTP_CLIENT = re.compile(r"\b(curl|wget|urllib|requests|httpx|http\.client)\b")
_LOCAL_URL = re.compile(r"http://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(?::(\d{1,5}))?(/[^\s'\"\\)]*)?")


def parse_depends_on(label: str | None) -> list[tuple[str, str]]:
    """`db:service_healthy:false,cache:service_started:false` -> [("db", "service_healthy"), ...]."""
    out = []
    for part in (label or "").split(","):
        fields = part.strip().split(":")
        if fields[0]:
            out.append((fields[0], fields[1] if len(fields) > 1 and fields[1] else "service_started"))
    return out


def http_probe(command: list[str] | None, container_ports: set[int]) -> tuple[str, int] | None:
    """(path, port) when a healthcheck only fetches a plain-HTTP URL on the container itself
    (curl/wget/python urllib...), so it can be an httpGet probe that needs no tool in the image."""
    text = " ".join(command or [])
    if not _HTTP_CLIENT.search(text) or "https://" in text:
        return None
    urls = _LOCAL_URL.findall(text)
    if len(urls) != 1:
        return None
    port, path = int(urls[0][0] or 80), urls[0][1] or "/"
    return (path, port) if port in container_ports else None


def _probes(sp: ServicePlan, is_db: bool) -> None:
    """Healthcheck -> readiness (as before) plus a liveness probe with the same check, delayed and tolerant,
    like a hand-written file; plain-HTTP checks become httpGet."""
    ready = sp.probes.readiness
    if ready is None:
        return
    http = http_probe(ready.command, {p.target_port for p in sp.ports}) if ready.type == "exec" else None
    if http:
        ready = ready.model_copy(update={"type": "http", "command": None, "path": http[0], "port": http[1],
                                         "evidence": f"{ready.evidence}; plain HTTP check as httpGet"[:500]})
        sp.probes.readiness = ready
    sp.probes.liveness = Probe(
        type=ready.type, command=ready.command, path=ready.path, port=ready.port,
        initial_delay_seconds=max(ready.initial_delay_seconds or 0, 60 if is_db else 30),
        period_seconds=max(ready.period_seconds or 0, 15), timeout_seconds=ready.timeout_seconds,
        failure_threshold=5, evidence=f"{ready.evidence}; liveness: same check, delayed and tolerant"[:500])
    sp.notes = [n for n in sp.notes if n.field != "probes"]
    sp.notes.append(Note(severity="info", field="probes", message=(
        "readiness and liveness probes from the Docker healthcheck"
        + (f" (HTTP GET {http[0]} on port {http[1]})" if http else "") + "; liveness restarts the container "
        f"after 5 failed checks, starting {sp.probes.liveness.initial_delay_seconds}s after start.")))


def simple_plan(plan: MigrationPlan, model: ApplicationModel, *, image_registry: str, external_access: str,
                load_balancer_ip: str | None, load_balancer_port: int = 80, layout: str = "steps") -> MigrationPlan:
    """Shape the default plan like hand-written OpenShift files (numbered step files, or one file), Deployments,
    Docker volume names,
    images from the chosen registry, anyuid only for images that must start as root, chosen external access,
    liveness probes, init containers for compose `depends_on`, and default PVC sizes."""
    plan.layout = "single" if layout == "single" else "steps"
    lb_port_used = False
    sizes: dict[str, str] = {}
    projects = {c.name: c.compose_project for c in model.containers}
    claims: dict[tuple[str, str], str] = {}
    used: set[str] = set()

    def claim_for(source_type: str, source: str, project: str | None, read_only: bool) -> str:
        key = (source_type, source)
        if key not in claims:
            if source_type == "volume":
                base = source[len(project) + 1:] if project and source.startswith(f"{project}_") else source
            else:
                base = source.rstrip("/").rsplit("/", 1)[-1] or "data"
                base = f"{base}-code" if read_only else base
            name, n = dns_label(base, 55), 2
            while name in used:
                name, n = f"{dns_label(base, 50)}-{n}", n + 1
            used.add(name)
            claims[key] = name
        return claims[key]

    for key, sp in sorted(plan.services.items()):
        svc = model.services.get(key)
        if svc is None:
            continue
        container = svc.defined_in[0].removeprefix("container:") if svc.defined_in else ""
        project = projects.get(container)
        repo = _repo_name(sp.source_image)
        is_db = any(repo.startswith(k) for k in _DATA_DIRS)
        sp.notes = [n for n in sp.notes if n.field not in ("kind", "route")]
        sp.tier = "database" if is_db else "app"
        if sp.kind == "StatefulSet":
            sp.kind = "Deployment"
        if sp.kind == "Deployment" and is_db:
            sp.notes.insert(0, Note(severity="review", field="kind", message=(
                f"`{repo}` keeps its data on a PVC: single-replica Deployment with the Recreate strategy. "
                "Plan backup and restore for it.")))
        for st in sp.storage:
            if st.kind == "pvc" and st.source:
                st.claim_name = claim_for(st.source_type, st.source, project, st.read_only)
            if st.kind == "pvc" and st.claim_name:
                st.size = sizes.setdefault(st.claim_name, SIZE_CODE if st.source_type == "bind" and st.read_only
                                           else SIZE_DATA)
        _probes(sp, is_db)
        sp.image = target_image(sp.source_image, plan.namespace, image_registry)
        user = (svc.security.user or "").split(":", 1)[0]
        if repo in ROOT_START_IMAGES and user in ("", "root", "0"):
            sp.scc = "anyuid"
            sp.notes.append(Note(severity="review", field="security", message=(
                f"the `{repo}` image starts as root: it gets its own ServiceAccount, which an administrator must "
                "allow to use the anyuid SCC (the command is in the YAML).")))
        published = [p for p in svc.ports if p.published]
        if not published or is_db or external_access == "none":
            continue
        targets = {str(p.target): p for p in published}
        if external_access == "route":
            first = next((pp for pp in sp.ports if str(pp.target_port) in targets), None)
            if first is not None:
                sp.route = RoutePlan(enabled=True, port_name=first.name)
                sp.notes.append(Note(severity="review", field="route", message=(
                    f"HTTPS Route (edge TLS) to port {first.target_port}, published as "
                    f"{targets[str(first.target_port)].published} on Docker. Remove it if the port is not HTTP.")))
        else:
            sp.service_type = "LoadBalancer"
            sp.load_balancer_ip = load_balancer_ip
            first = next((pp for pp in sp.ports if str(pp.target_port) in targets), None)
            seen: set[int] = set()
            for pp in sp.ports:
                pub = targets.get(str(pp.target_port))
                if pp is first and not lb_port_used:
                    want: int | None = load_balancer_port  # e.g. 80 -> 8000, as in a hand-written file
                else:
                    want = int(pub.published) if pub and str(pub.published).isdigit() else None
                if want is not None and want not in seen:
                    pp.port = want
                seen.add(pp.port)
            lb_port_used = lb_port_used or first is not None
            sp.notes.append(Note(severity="review", field="route", message=(
                "LoadBalancer Service (MetalLB): " + ", ".join(f"{p.port} -> {p.target_port}" for p in sp.ports)
                + (f", IP {load_balancer_ip}." if load_balancer_ip else "; set the IP in the YAML."))))
    _dependencies(plan, model)
    return plan


def _probe_label(kind: str, p: Probe) -> str:
    what = f"HTTP GET {p.path} :{p.port}" if p.type == "http" else f"TCP :{p.port}" if p.type == "tcp" \
        else " ".join(p.command or [])[:80]
    return f"{kind}: {what}"


SIZE_RE = re.compile(r"^[1-9]\d{0,5}(Mi|Gi|Ti)$")


def set_sizes(db: Session, m: Migration, user: User, sizes: dict[str, str]) -> None:
    """PVC sizes chosen in the review step (claim -> size), stored as a new plan revision."""
    plan = MigrationPlan.model_validate(m.plan)
    known = {st.claim_name: st for sp in plan.services.values() for st in sp.storage if st.claim_name}
    for claim, size in sizes.items():
        if claim not in known:
            raise QuickError(422, "unknown_claim", f"`{claim}` is not a volume of this migration")
        if not SIZE_RE.match(size):
            raise QuickError(422, "invalid_size", f"`{size}` is not a size such as 10Gi or 500Mi")
    if all(known[c].size == s for c, s in sizes.items()):
        return
    for sp in plan.services.values():
        for st in sp.storage:
            if st.claim_name in sizes:
                st.size = sizes[st.claim_name]
    msvc._store_plan(db, m, plan, user, reason="PVC sizes set in the Migrate wizard")


def _dependencies(plan: MigrationPlan, model: ApplicationModel) -> None:
    """Compose `depends_on` (recorded by Compose >= 2.20 as a container label) -> wait-for init containers."""
    by_container = {c.name: c for c in model.containers}
    by_compose: dict[tuple[str | None, str], str] = {}
    for key, svc in model.services.items():
        c = by_container.get(svc.defined_in[0].removeprefix("container:")) if svc.defined_in else None
        if c is not None and c.compose_service:
            by_compose[(c.compose_project, c.compose_service)] = key
    for key, sp in sorted(plan.services.items()):
        svc = model.services.get(key)
        c = by_container.get(svc.defined_in[0].removeprefix("container:")) if svc and svc.defined_in else None
        if c is None or not sp.include:
            continue
        if DEPENDS_ON_LABEL not in c.labels:
            if c.compose_project and len(plan.services) > 1:
                sp.notes.append(Note(severity="info", field="depends_on", message=(
                    "no depends_on information on the container (Compose older than 2.20): no init container "
                    "waits for other services; the application must retry until they are ready.")))
            continue
        for dep, condition in parse_depends_on(c.labels.get(DEPENDS_ON_LABEL)):
            dkey = by_compose.get((c.compose_project, dep))
            dsp = plan.services.get(dkey) if dkey else None
            if dsp is None or not dsp.include or not dsp.ports or dsp.name == sp.name:
                sp.notes.append(Note(severity="review", field="depends_on", message=(
                    f"depends on `{dep}` ({condition}), which is not part of this migration (or has no port): "
                    "make sure it is reachable from the namespace.")))
                continue
            sp.wait_for.append(WaitFor(host=dsp.name, port=dsp.ports[0].port,
                                       evidence=f"compose depends_on: {dep} ({condition})"))
            sp.notes = [n for n in sp.notes if n.field != "depends_on" or dep not in n.message]
            sp.notes.append(Note(severity="info", field="depends_on", message=(
                f"init container waits until {dsp.name}:{dsp.ports[0].port} accepts connections "
                f"(compose depends_on `{dep}`, {condition}).")))


def start(db: Session, user: User, *, server: SourceServer, container_ids: list[uuid.UUID], name: str,
          namespace: str, crypto: Crypto, artifacts: ArtifactStore, target_architecture: str,
          image_registry: str = "internal", external_access: str = "route",
          load_balancer_ip: str | None = None, load_balancer_port: int = 80, layout: str = "steps") -> Migration:
    """Create the project, runtime model, analysis and migration for the selected discovered containers."""
    wanted = list(dict.fromkeys(container_ids))
    found = {r.id: r for r in db.scalars(select(ContainerRecord).where(
        ContainerRecord.id.in_(wanted), ContainerRecord.source_server_id == server.id,
        ContainerRecord.project_id.is_(None)))}
    if not wanted or len(found) != len(wanted):
        raise QuickError(422, "unknown_containers", "some containers are not in the latest discovery; run Discover again")
    project = Project(name=name, owner_id=user.id,
                      description=f"{len(wanted)} container(s) from {server.name} -> namespace {namespace}")
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=user.role))
    copies = [_copy_container(db, found[i], project.id, crypto) for i in wanted]
    db.flush()
    inv = ComposeInvocation(project_id=project.id, name=name, compose_files=[], project_directory=None,
                            env_files=None, profiles=[], project_name=name, overrides={}, sensitivity_overrides={},
                            source_server_id=server.id, origin="runtime",
                            runtime_container_ids=[str(c.id) for c in copies])
    db.add(inv)
    db.flush()
    resolve_and_persist(db, inv, crypto=crypto, artifacts=artifacts, user=user)
    analyze_invocation(db, inv, user=user, target_architecture=target_architecture)
    m = Migration(project_id=project.id, invocation_id=inv.id, name=name, state="DRAFT", target_namespace=namespace,
                  created_by=user.id, state_history=[], plan_revision=0)
    db.add(m)
    db.flush()
    msvc.refresh(db, m, user)
    _, model = msvc._model(db, m)
    plan = simple_plan(build_plan(model, namespace=namespace, app_name=name), model, image_registry=image_registry,
                       external_access=external_access, load_balancer_ip=load_balancer_ip,
                       load_balancer_port=load_balancer_port, layout=layout)
    msvc._store_plan(db, m, plan, user, reason="simple flow plan")
    return m


def _open_findings(db: Session, m: Migration) -> list[MigrationFinding]:
    rows = db.scalars(select(MigrationFinding).where(
        MigrationFinding.invocation_id == m.invocation_id, MigrationFinding.detected.is_(True),
        MigrationFinding.status == OPEN))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(rows, key=lambda f: (order.get(f.severity, 9), f.component or "", f.rule_id))


def compatibility_summary(findings: list[MigrationFinding], services: int) -> dict[str, int]:
    """Score for the wizard: every rule checked on every service; a (rule, service) pair with an open finding
    fails. Blockers (critical/high) also cost 10 points each, so a high pass rate cannot hide them."""
    checks = len(RULES) * max(1, services)
    failed = {(f.rule_id, f.component) for f in findings}
    blockers = sum(1 for f in findings if f.severity in msvc.BLOCKING_SEVERITIES)
    warnings = sum(1 for f in findings if f.severity in ("medium", "low"))
    passed = max(0, checks - len(failed))
    score = max(0, round(100 * passed / checks) - 10 * blockers)
    return {"score": score, "checks": checks, "passed": passed, "warnings": warnings, "blockers": blockers}


def reconfigure(db: Session, m: Migration, user: User, *, image_registry: str, external_access: str,
                load_balancer_ip: str | None, load_balancer_port: int, layout: str = "steps") -> None:
    """Change the target settings after the analysis (wizard step 3) by rebuilding the simple plan."""
    if m.state not in sm.PLANNING:
        raise QuickError(409, "invalid_state", f"the migration is {m.state} and can no longer be changed")
    _, model = msvc._model(db, m)
    namespace = m.target_namespace or m.name
    plan = simple_plan(build_plan(model, namespace=namespace, app_name=m.name), model, image_registry=image_registry,
                       external_access=external_access, load_balancer_ip=load_balancer_ip,
                       load_balancer_port=load_balancer_port, layout=layout)
    msvc._store_plan(db, m, plan, user, reason="target settings changed in the Migrate wizard")


def review(db: Session, m: Migration) -> dict[str, Any]:
    """Everything the confirmation screen shows. Secret variables are listed by name only."""
    snap, model = msvc._model(db, m)
    plan = (MigrationPlan.model_validate(m.plan) if m.plan
            else build_plan(model, namespace=m.target_namespace or m.name, app_name=m.name))
    check = validate_plan(plan)
    env = msvc.environment_entries(db, m, snap)
    containers = {c.name: c for c in model.containers}
    services = []
    for name, svc in model.services.items():
        p = plan.services.get(name)
        entries = env.get(name, [])
        container = (svc.defined_in[0].removeprefix("container:") if svc.defined_in else None)
        services.append({
            "name": name, "container": container,
            "state": containers[container].state if container in containers else None,
            "image": svc.image.declared_reference, "target_image": p.image if p else None,
            "scc": p.scc if p else None,
            "access": ("route" if p.route.enabled else "loadbalancer" if p.service_type == "LoadBalancer" else None)
            if p else None,
            "kind": p.kind if p else None, "replicas": p.replicas if p else None,
            "ports": [f"{x.port}/{x.protocol}" for x in p.ports] if p else [],
            "storage": [{"mount_path": s.mount_path, "kind": s.kind, "size": s.size, "reason": s.reason,
                         "claim": s.claim_name, "read_only": s.read_only}
                        for s in p.storage] if p else [],
            "wait_for": [f"{w.host}:{w.port}" for w in p.wait_for] if p else [],
            "probes": [_probe_label(kind, pr) for kind, pr in (("readiness", p.probes.readiness),
                       ("liveness", p.probes.liveness)) if pr is not None] if p else [],
            "config_vars": sorted(e.name for e in entries if e.target == "configmap"),
            "secret_vars": sorted(e.name for e in entries if e.target in ("secret", "existing_secret")),
            "notes": [n.model_dump() for n in p.notes] if p else [],
        })
    findings = _open_findings(db, m)
    blocking = [f for f in findings if f.severity in msvc.BLOCKING_SEVERITIES]
    return {
        "migration": msvc.migration_out(db, m), "project_id": str(m.project_id), "namespace": plan.namespace,
        "layout": plan.layout,
        "services": services, "findings": [finding_out(f) for f in findings], "blocking_findings": len(blocking),
        "compatibility": compatibility_summary(findings, len(model.services)),
        "plan_errors": check["errors"], "plan_warnings": check["warnings"],
    }


def generate(db: Session, m: Migration, user: User, *, accept_reason: str | None,
             kubeconform: dict[str, Any] | None = None, sizes: dict[str, str] | None = None) -> dict[str, Any]:
    """Record the confirmation, then plan, render and validate. Returns the manifest set and validation report."""
    if m.state not in sm.PLANNING:
        raise QuickError(409, "invalid_state", f"this migration is {m.state}; open it in the advanced view")
    if sizes:
        if not m.plan:
            raise QuickError(409, "no_plan", "this migration has no plan yet; open it in the advanced view")
        set_sizes(db, m, user, sizes)
    blocking = [f for f in _open_findings(db, m) if f.severity in msvc.BLOCKING_SEVERITIES]
    reason = (accept_reason or "").strip()
    if blocking and len(reason) < 3:
        raise QuickError(409, "findings_need_acceptance",
                         f"{len(blocking)} critical/high issue(s) must be accepted with a reason before generating")
    for f in blocking:
        set_status(f, status=ACCEPTED_RISK, reason=reason, user=user)
    inv = db.get(ComposeInvocation, m.invocation_id)
    assert inv is not None
    inv.approval_status = "approved"
    db.flush()
    msvc.refresh(db, m, user)
    if not m.plan:
        msvc.create_default_plan(db, m, user, mappings=None, reset=False)
    msvc.refresh(db, m, user)
    if sm.rank(m.state) < sm.rank("PLAN_READY"):
        open_gates = [g["message"] for g in msvc.gates(db, m) if not g["ok"]]
        raise QuickError(409, "not_ready", "; ".join(open_gates) or f"migration is {m.state}")
    ms, created = msvc.generate(db, m, user)
    db.flush()  # the new manifest set must be visible to validate()
    ms, report = msvc.validate(db, m, user, kubeconform=kubeconform)
    return {"manifest_set": msvc.manifest_out(ms, files=True), "created": created, "validation": report,
            "state": m.state, "accepted_findings": [str(f.id) for f in blocking]}


__all__ = ["QuickError", "start", "review", "generate", "container_summary"]

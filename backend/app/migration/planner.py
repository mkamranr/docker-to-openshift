"""Default migration plan from the resolved ADM (spec §10.1-10.3). Deterministic; never invents values.

Anything the source does not state (storage sizes, HTTP exposure, health endpoints) becomes a
`review` note instead of a guess. The reviewer edits the plan before manifests are generated.
"""

from __future__ import annotations

import shlex
from typing import Any

from app.adm.schema import ApplicationModel, HealthCheck, Service
from app.analysis.rules import _CONFIG_EXT, _CRITICAL_HOST_PATHS, _DATA_DIRS, _SYSTEM_HOST_PATHS, _repo_name, _under

from . import k8s
from .plan import (
    MigrationPlan, Note, PortPlan, Probe, Probes, RegistryMapping, Resources, ServicePlan, StoragePlan, map_image,
)

DEFAULT_PVC_SIZE = "1Gi"
_DOCKER_HC_DEFAULTS = {"interval": 30, "timeout": 30, "retries": 3}
_MAX_PORT_RANGE = 20


def _split(value: list[str] | str | None, field: str, notes: list[Note]) -> list[str] | None:
    if value is None:
        return None
    if isinstance(value, list):
        return [str(v) for v in value]
    try:
        return shlex.split(value)
    except ValueError:
        notes.append(Note(severity="review", field=field,
                          message=f"`{field}` string could not be split like Compose does; set it explicitly"))
        return None


def _probe_command(test: list[str] | str | None) -> list[str] | None:
    if test is None:
        return None
    if isinstance(test, str):
        return ["/bin/sh", "-c", test] if test.strip() else None
    if not test or test[0] == "NONE":
        return None
    if test[0] == "CMD":
        return [str(t) for t in test[1:]] or None
    if test[0] == "CMD-SHELL":
        return ["/bin/sh", "-c", " ".join(str(t) for t in test[1:])] if len(test) > 1 else None
    return [str(t) for t in test]


def _readiness(hc: HealthCheck | None, evidence: str) -> Probe | None:
    if hc is None or hc.disabled:
        return None
    cmd = _probe_command(hc.test)
    if not cmd:
        return None
    period = k8s.duration_seconds(hc.interval) or _DOCKER_HC_DEFAULTS["interval"]
    start = k8s.duration_seconds(hc.start_period)
    return Probe(type="exec", command=cmd, period_seconds=period,
                 timeout_seconds=k8s.duration_seconds(hc.timeout) or _DOCKER_HC_DEFAULTS["timeout"],
                 failure_threshold=hc.retries or _DOCKER_HC_DEFAULTS["retries"],
                 initial_delay_seconds=start, evidence=evidence)


def _ports(svc: Service, notes: list[Note]) -> list[PortPlan]:
    found: list[tuple[int, str]] = []

    def add(spec: Any, proto: str, origin: str) -> None:
        text = str(spec)
        if "-" in text:
            lo_s, _, hi_s = text.partition("-")
            if lo_s.isdigit() and hi_s.isdigit() and 0 < int(hi_s) - int(lo_s) < _MAX_PORT_RANGE:
                for n in range(int(lo_s), int(hi_s) + 1):
                    add(n, proto, origin)
            else:
                notes.append(Note(severity="review", field="ports",
                                  message=f"port range `{text}` from {origin} is too large to map; list the ports needed"))
            return
        if not text.isdigit() or not 0 < int(text) <= 65535:
            notes.append(Note(severity="review", field="ports", message=f"port `{text}` from {origin} is not a number"))
            return
        key = (int(text), proto.upper())
        if key not in found:
            found.append(key)

    published = []
    for p in svc.ports:
        add(p.target, p.protocol or "tcp", "ports")
        if p.published:
            published.append(f"{p.published}->{p.target}")
    for e in svc.expose:
        num, _, proto = str(e).partition("/")
        add(num, proto or "tcp", "expose")
    if published:
        notes.append(Note(severity="review", field="route",
                          message="published on the source host as " + ", ".join(published) + ". Inside the cluster "
                                  f"the Service `{k8s.dns_label(svc.name)}` exposes the container ports. Enable a Route "
                                  "only for HTTP(S) endpoints that must be reachable from outside the cluster."))
    return [PortPlan(name=k8s.port_name(n, proto), port=n, target_port=n,
                     protocol=proto if proto in ("TCP", "UDP", "SCTP") else "TCP") for n, proto in found]


def _storage(svc: Service, app: str, stateful: bool, notes: list[Note]) -> list[StoragePlan]:
    out: list[StoragePlan] = []
    for v in svc.volumes:
        base = dict(mount_path=v.target, source=v.source, source_type=v.type, read_only=v.read_only)
        if v.type == "volume" and v.source:
            claim = k8s.dns_label(v.source if stateful else f"{app}-{v.source}")
            out.append(StoragePlan(kind="pvc", claim_name=claim, size=DEFAULT_PVC_SIZE, **base))
            notes.append(Note(severity="review", field="storage",
                              message=f"volume `{v.source}` -> PVC `{claim}`: size {DEFAULT_PVC_SIZE} is a placeholder; "
                                      "set it from the source volume's actual usage plus growth."))
        elif v.type == "bind" and v.source:
            src = v.source
            if _under(src, _CRITICAL_HOST_PATHS):
                out.append(StoragePlan(kind="omit", reason="container runtime socket is not available in OpenShift",
                                       **base))
                notes.append(Note(severity="review", field="storage",
                                  message=f"`{src}` is not mounted: the function that needs it must be redesigned."))
            elif src.startswith("/") and _under(src, _SYSTEM_HOST_PATHS):
                out.append(StoragePlan(kind="omit", reason="host system paths are not mounted (hostPath not allowed)",
                                       **base))
                notes.append(Note(severity="review", field="storage",
                                  message=f"host system path `{src}` is not mounted; review what the service reads there."))
            else:
                name = src.rstrip("/").rsplit("/", 1)[-1] or "data"
                claim = k8s.dns_label(f"{app}-{svc.name}-{name}")
                out.append(StoragePlan(kind="pvc", claim_name=claim, size=DEFAULT_PVC_SIZE, **base))
                hint = ("it looks like a configuration file: a ConfigMap/Secret is usually the better target"
                        if _CONFIG_EXT.search(src) else "copy the existing data into the PVC before cut-over")
                notes.append(Note(severity="review", field="storage",
                                  message=f"bind mount `{src}` -> PVC `{claim}` ({DEFAULT_PVC_SIZE} placeholder); {hint}."))
        elif v.type == "tmpfs":
            out.append(StoragePlan(kind="emptyDir", memory_medium=True, **base))
        elif v.type == "anonymous":
            out.append(StoragePlan(kind="emptyDir", **base))
            notes.append(Note(severity="review", field="storage",
                              message=f"anonymous volume at `{v.target}` -> emptyDir (lost on pod restart); "
                                      "use a PVC if the data must persist."))
        else:
            out.append(StoragePlan(kind="omit", reason=f"volume type `{v.type}` has no OpenShift equivalent", **base))
    return out


def _resources(svc: Service, notes: list[Note]) -> Resources:
    r = svc.resources
    conv = {
        "cpu_limit": (r.cpu_limit, k8s.cpu_quantity), "cpu_request": (r.cpu_reservation, k8s.cpu_quantity),
        "memory_limit": (r.memory_limit, k8s.memory_quantity),
        "memory_request": (r.memory_reservation, k8s.memory_quantity),
    }
    values: dict[str, str | None] = {}
    for field, (raw, fn) in conv.items():
        values[field] = fn(raw) if raw is not None else None
        if raw is not None and values[field] is None:
            notes.append(Note(severity="review", field=f"resources.{field}",
                              message=f"source value `{raw}` could not be converted exactly; set it manually"))
    if not any(values.values()):
        notes.append(Note(severity="info", field="resources",
                          message="no CPU/memory constraints in the source; the namespace defaults (LimitRange) apply"))
    return Resources(**values)


def _runtime_healthcheck(model: ApplicationModel, service: str) -> HealthCheck | None:
    for c in model.containers:
        if c.compose_service == service and c.healthcheck is not None:
            return c.healthcheck
    return None


def plan_service(model: ApplicationModel, svc: Service, app: str, mappings: list[RegistryMapping],
                 baseline: dict[str, Any] | None) -> ServicePlan:
    notes: list[Note] = []
    repo = _repo_name(svc.image.declared_reference)
    is_db = any(repo.startswith(k) for k in _DATA_DIRS)
    has_data = any(v.type in ("volume", "bind") for v in svc.volumes)
    kind = "StatefulSet" if is_db and has_data else "Deployment"
    if kind == "StatefulSet":
        notes.append(Note(severity="review", field="kind",
                          message=f"`{repo}` is a database image with persistent data: proposed as a StatefulSet with "
                                  "per-pod volume claims. Database workloads need storage and operational review "
                                  "(backup, restore, upgrade, replication)."))

    if not svc.image.declared_reference:
        notes.append(Note(severity="review", field="image",
                          message="the service has no image (build-only). Images are never rebuilt: provide the "
                                  "already-built image reference."))
    image = map_image(svc.image.declared_reference, mappings)

    replicas = svc.replicas if svc.replicas is not None else 1
    if svc.replicas is None:
        notes.append(Note(severity="info", field="replicas", message="no replica count in the source; using 1"))

    hc_evidence, hc = None, svc.healthcheck
    if hc is not None:
        files = [c.file for c in svc.provenance.get("healthcheck", [])]
        hc_evidence = f"Compose healthcheck ({', '.join(files) or 'compose files'})"
    else:
        hc = _runtime_healthcheck(model, svc.name)
        if hc is not None:
            hc_evidence = "healthcheck observed on the running container (docker inspect)"
    readiness = _readiness(hc, hc_evidence or "")
    if readiness is None:
        notes.append(Note(severity="review", field="probes",
                          message="no usable healthcheck in the source: no probes are configured. Add a readiness "
                                  "probe only for an endpoint or command the application is known to provide."))
    else:
        notes.append(Note(severity="review", field="probes",
                          message="the healthcheck maps to a readiness probe. A liveness probe would restart the "
                                  "container on failure (Docker only marks it unhealthy); add one deliberately."))

    for dep in svc.depends_on:
        notes.append(Note(severity="info", field="depends_on",
                          message=f"depends_on `{dep.service}` ({dep.condition}) is not translated into startup "
                                  f"ordering; the service reaches it via the Service DNS name "
                                  f"`{k8s.dns_label(dep.service)}`. Make sure the client retries until it is ready."))
    for net, aliases in svc.networks.items():
        extra = [a for a in aliases if a != svc.name]
        if extra:
            notes.append(Note(severity="review", field="networks",
                              message=f"network aliases {', '.join(extra)} on `{net}` are not created; clients must "
                                      f"use `{k8s.dns_label(svc.name)}` or add Services for the aliases."))
    if svc.restart in ("no", None) and kind == "Deployment":
        notes.append(Note(severity="info", field="restart",
                          message="Deployments always restart failed containers; choose Job if this is a one-off task."))
    sec = svc.security
    if sec.privileged or sec.cap_add or sec.devices or sec.network_mode == "host" or sec.pid or sec.ipc:
        notes.append(Note(severity="review", field="security",
                          message="privileged settings, added capabilities, devices and host namespaces are not "
                                  "rendered; manifests target the restricted-v2 SCC. See the compatibility findings."))
    if sec.user:
        notes.append(Note(severity="review", field="security",
                          message=f"the source runs as user `{sec.user}`; OpenShift assigns an arbitrary UID. "
                                  "runAsUser is not set."))
    if baseline and baseline.get("baseline") == "runtime":
        notes.append(Note(severity="review", field="baseline",
                          message="runtime baseline selected: this plan is derived from the declared configuration; "
                                  "apply the runtime differences shown in the comparison through plan edits and "
                                  "target overrides."))
    if svc.unmodelled_attributes:
        notes.append(Note(severity="review", field="unmodelled",
                          message="Compose attributes not mapped: " + ", ".join(sorted(svc.unmodelled_attributes))))

    return ServicePlan(
        source_service=svc.name, name=k8s.dns_label(svc.name), include=svc.enabled, kind=kind, replicas=replicas,
        image=image, source_image=svc.image.declared_reference,
        command=_split(svc.entrypoint, "entrypoint", notes), args=_split(svc.command, "command", notes),
        working_dir=svc.working_dir, ports=_ports(svc, notes), probes=Probes(readiness=readiness),
        resources=_resources(svc, notes), storage=_storage(svc, app, kind == "StatefulSet", notes), notes=notes,
    )


def build_plan(model: ApplicationModel, *, namespace: str, mappings: list[RegistryMapping] | None = None,
               baselines: dict[str, Any] | None = None, app_name: str | None = None) -> MigrationPlan:
    app = k8s.dns_label(app_name or (model.invocation.project_name if model.invocation else None) or "app")
    maps = list(mappings or [])
    services = {name: plan_service(model, svc, app, maps, (baselines or {}).get(name))
                for name, svc in sorted(model.services.items())}
    for name, svc in model.services.items():
        if not svc.enabled:
            services[name].notes.insert(0, Note(severity="info", field="include",
                                                message="excluded: the service is not enabled by the selected profiles"))
    users: dict[str, set[str]] = {}
    for name, svc in model.services.items():
        for v in svc.volumes:
            if v.type == "volume" and v.source:
                users.setdefault(v.source, set()).add(name)
    for name, sp in services.items():
        if sp.kind != "StatefulSet":
            continue
        for st in sp.storage:
            others = sorted(users.get(st.source or "", set()) - {name}) if st.source_type == "volume" else []
            if others:
                sp.notes.append(Note(severity="review", field="storage",
                                     message=f"volume `{st.source}` is also used by {', '.join(others)}; a StatefulSet "
                                             "gets its own per-pod claim, so the data is no longer shared. Decide "
                                             "which workload owns the data, or use a Deployment with a shared PVC."))
    plan = MigrationPlan(namespace=namespace, app_name=app, registry_mappings=maps, services=services)
    _stateful_claim_names(plan)
    return plan


def _stateful_claim_names(plan: MigrationPlan) -> None:
    """StatefulSet claim templates are per pod (`<template>-<sts>-<n>`); keep template names short and unique."""
    for s in plan.services.values():
        if s.kind != "StatefulSet":
            continue
        used: set[str] = set()
        for st in s.storage:
            if st.kind == "pvc" and st.claim_name:
                name = st.claim_name[:40].rstrip("-") or "data"
                while name in used:
                    name = f"{name[:36]}-{len(used)}"
                used.add(name)
                st.claim_name = name


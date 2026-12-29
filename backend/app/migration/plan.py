"""Migration plan (`plan/v1`): the reviewed, editable input of the deterministic renderer (spec §10, §15.7).

The plan describes *structure* only — workload kinds, images, ports, probes, storage, resources.
Environment values are never copied into the plan: the renderer reads them from the resolved
snapshot and the target-override table, so a plan can be shown, diffed and exported safely.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .k8s import DNS1123_SUBDOMAIN, PORT_NAME, is_label

PLAN_SCHEMA_VERSION = "plan/v1"
WORKLOAD_KINDS = ("Deployment", "StatefulSet", "Job", "CronJob")
_QTY_STORAGE = re.compile(r"^\d+(Ki|Mi|Gi|Ti)$")
_QTY_MEM = re.compile(r"^\d+(Ki|Mi|Gi|Ti)?$")
_QTY_CPU = re.compile(r"^(\d+m|\d+(\.\d{1,3})?)$")
_IP = re.compile(r"^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$")
_CRON = re.compile(r"^(@(yearly|annually|monthly|weekly|daily|midnight|hourly)|(\S+\s+){4}\S+)$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Note(_Strict):
    severity: Literal["info", "warning", "review"] = "info"
    field: str | None = None
    message: str


class Probe(_Strict):
    type: Literal["exec", "http", "tcp"]
    command: list[str] | None = None
    path: str | None = None
    port: int | str | None = None
    period_seconds: int | None = Field(default=None, ge=1, le=3600)
    timeout_seconds: int | None = Field(default=None, ge=1, le=3600)
    failure_threshold: int | None = Field(default=None, ge=1, le=100)
    initial_delay_seconds: int | None = Field(default=None, ge=0, le=3600)
    evidence: str = Field(min_length=1, max_length=500)  # where the probe comes from — probes are never invented


class Probes(_Strict):
    readiness: Probe | None = None
    liveness: Probe | None = None
    startup: Probe | None = None


class PortPlan(_Strict):
    name: str
    port: int = Field(ge=1, le=65535)
    target_port: int = Field(ge=1, le=65535)
    protocol: Literal["TCP", "UDP", "SCTP"] = "TCP"


class RoutePlan(_Strict):
    enabled: bool = False
    port_name: str | None = None
    host: str | None = None
    path: str | None = None
    tls_termination: Literal["edge", "reencrypt", "passthrough"] | None = "edge"
    insecure_policy: Literal["Redirect", "Allow", "None"] = "Redirect"


class StoragePlan(_Strict):
    mount_path: str
    source: str | None = None  # Compose volume name / bind path (informational)
    source_type: str
    kind: Literal["pvc", "emptyDir", "omit"]
    claim_name: str | None = None
    size: str | None = None
    storage_class: str | None = None
    access_mode: Literal["ReadWriteOnce", "ReadWriteMany", "ReadOnlyMany", "ReadWriteOncePod"] = "ReadWriteOnce"
    read_only: bool = False
    memory_medium: bool = False  # tmpfs -> emptyDir{medium: Memory}
    reason: str | None = None


class WaitFor(_Strict):
    """Init container that waits until another Service accepts TCP connections (compose `depends_on`)."""
    host: str  # plan name (= Service name) of the dependency
    port: int = Field(ge=1, le=65535)
    evidence: str = Field(min_length=1, max_length=500)


class Resources(_Strict):
    cpu_request: str | None = None
    cpu_limit: str | None = None
    memory_request: str | None = None
    memory_limit: str | None = None


class ServicePlan(_Strict):
    source_service: str
    name: str
    include: bool = True
    kind: Literal["Deployment", "StatefulSet", "Job", "CronJob"] = "Deployment"
    replicas: int = Field(default=1, ge=0, le=100)
    schedule: str | None = None
    image: str | None = None
    source_image: str | None = None
    command: list[str] | None = None
    args: list[str] | None = None
    working_dir: str | None = None
    ports: list[PortPlan] = Field(default_factory=list)
    route: RoutePlan = Field(default_factory=RoutePlan)
    probes: Probes = Field(default_factory=Probes)
    resources: Resources = Field(default_factory=Resources)
    storage: list[StoragePlan] = Field(default_factory=list)
    # restricted-v2 (default) or anyuid: images that must start as root (e.g. the official postgres image)
    # get their own ServiceAccount; an administrator grants it the anyuid SCC.
    scc: Literal["restricted-v2", "anyuid"] = "restricted-v2"
    # database services get their own step files (db, db-service) in the step-by-step layout
    tier: Literal["app", "database"] = "app"
    service_type: Literal["ClusterIP", "LoadBalancer"] = "ClusterIP"
    load_balancer_ip: str | None = None  # MetalLB fixed IP; None renders a CHANGE_ME placeholder
    wait_for: list[WaitFor] = Field(default_factory=list)
    notes: list[Note] = Field(default_factory=list)


class RegistryMapping(_Strict):
    source_prefix: str = Field(min_length=1, max_length=500)
    target_prefix: str = Field(min_length=1, max_length=500)


class MigrationPlan(_Strict):
    schema_version: Literal["plan/v1"] = PLAN_SCHEMA_VERSION
    namespace: str
    app_name: str
    registry_mappings: list[RegistryMapping] = Field(default_factory=list)
    image_pull_secret: str | None = None
    service_account: str | None = None
    default_storage_class: str | None = None
    # split: one object per file + kustomization (advanced view); single: one `<app>.yaml` to `oc apply -f`,
    # plus a Secret template and, for bind-mounted code, a loader pod; steps: numbered files in deployment
    # order (01-namespace, 02-pvc, ... app-service), one per manual step (default of the "Migrate" wizard).
    layout: Literal["split", "single", "steps"] = "split"
    services: dict[str, ServicePlan] = Field(default_factory=dict)


def normalize_image(ref: str) -> str:
    """Fully qualify a Docker reference the way the Docker CLI does (`nginx:1` -> `docker.io/library/nginx:1`)."""
    first, sep, rest = ref.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        return ref
    return f"docker.io/{ref}" if sep else f"docker.io/library/{ref}"


def map_image(ref: str | None, mappings: list[RegistryMapping]) -> str | None:
    """Apply the longest matching registry prefix mapping (whole path segments only). Never changes tags/digests.

    Unqualified references are matched in their fully-qualified form, so a `docker.io` mapping covers `nginx:1`.
    """
    if not ref:
        return ref
    for candidate in (ref, normalize_image(ref)):
        mapped = _map_exact(candidate, mappings)
        if mapped is not None:
            return mapped
    return ref


def _map_exact(ref: str, mappings: list[RegistryMapping]) -> str | None:
    best: RegistryMapping | None = None
    for m in mappings:
        p = m.source_prefix.rstrip("/")
        matches = ref.startswith(p + "/")
        if matches and (best is None or len(p) > len(best.source_prefix.rstrip("/"))):
            best = m
    if best is None:
        return None
    p = best.source_prefix.rstrip("/")
    return best.target_prefix.rstrip("/") + ref[len(p):]


def validate_plan(plan: MigrationPlan) -> dict[str, list[dict[str, str | None]]]:
    """Structural checks that must pass before manifests are generated. Returns errors and warnings."""
    errors: list[dict[str, str | None]] = []
    warnings: list[dict[str, str | None]] = []

    def err(service: str | None, field: str, msg: str) -> None:
        errors.append({"service": service, "field": field, "message": msg})

    def warn(service: str | None, field: str, msg: str) -> None:
        warnings.append({"service": service, "field": field, "message": msg})

    if not is_label(plan.namespace):
        err(None, "namespace", "namespace must be a DNS-1123 label (lowercase alphanumerics and '-', max 63)")
    if not is_label(plan.app_name):
        err(None, "app_name", "app_name must be a DNS-1123 label")
    for field, value in (("image_pull_secret", plan.image_pull_secret), ("service_account", plan.service_account)):
        if value is not None and not DNS1123_SUBDOMAIN.match(value):
            err(None, field, f"{field} must be a DNS-1123 name")
    included = {k: s for k, s in plan.services.items() if s.include}
    if not included:
        err(None, "services", "no service is included in the migration")
    seen_names: dict[str, str] = {}
    claims: dict[str, list[tuple[str, StoragePlan]]] = {}
    for key, s in included.items():
        if s.source_service != key:
            err(key, "source_service", "source_service must match the plan key")
        if not is_label(s.name):
            err(key, "name", f"`{s.name}` is not a DNS-1123 label")
        elif s.name in seen_names:
            err(key, "name", f"name `{s.name}` is also used by service `{seen_names[s.name]}`")
        else:
            seen_names[s.name] = key
        if not s.image:
            err(key, "image", "no image: the source declares no image (build-only service?); images are never rebuilt")
        if s.kind == "CronJob":
            if not s.schedule or not _CRON.match(s.schedule.strip()):
                err(key, "schedule", "CronJob requires a cron schedule (5 fields or @daily-style macro)")
        elif s.schedule:
            warn(key, "schedule", f"schedule is ignored for {s.kind}")
        if s.kind in ("Job", "CronJob"):
            if s.ports:
                warn(key, "ports", f"{s.kind} pods are not normally exposed through a Service")
            if s.route.enabled:
                err(key, "route", f"a Route cannot target a {s.kind}")
        if s.service_type == "LoadBalancer":
            if not s.ports:
                err(key, "service_type", "a LoadBalancer Service needs at least one port")
            if s.route.enabled:
                warn(key, "route", "the service is exposed by both a LoadBalancer and a Route")
            if s.load_balancer_ip and not _IP.match(s.load_balancer_ip):
                err(key, "load_balancer_ip", f"`{s.load_balancer_ip}` is not an IPv4 address")
        port_names, port_nums = set(), set()
        for p in s.ports:
            if not PORT_NAME.match(p.name):
                err(key, "ports", f"port name `{p.name}` must be <= 15 lowercase alphanumerics/'-'")
            if p.name in port_names:
                err(key, "ports", f"duplicate port name `{p.name}`")
            if (p.port, p.protocol) in port_nums:
                err(key, "ports", f"duplicate service port {p.port}/{p.protocol}")
            port_names.add(p.name)
            port_nums.add((p.port, p.protocol))
        if s.route.enabled:
            if not s.ports:
                err(key, "route", "a Route needs a Service port")
            elif s.route.port_name and s.route.port_name not in port_names:
                err(key, "route", f"route port `{s.route.port_name}` is not a service port")
            if s.route.host and not DNS1123_SUBDOMAIN.match(s.route.host):
                err(key, "route", "route host must be a DNS name")
            if s.route.path and not s.route.path.startswith("/"):
                err(key, "route", "route path must start with '/'")
            if s.route.tls_termination == "passthrough" and s.route.path:
                err(key, "route", "passthrough routes cannot use a path")
        for kind, probe in (("readiness", s.probes.readiness), ("liveness", s.probes.liveness),
                            ("startup", s.probes.startup)):
            if probe is None:
                continue
            if probe.type == "exec" and not probe.command:
                err(key, f"probes.{kind}", "exec probe requires a command")
            if probe.type == "http" and (not probe.path or not probe.path.startswith("/") or probe.port is None):
                err(key, f"probes.{kind}", "http probe requires a path starting with '/' and a port")
            if probe.type == "tcp" and probe.port is None:
                err(key, f"probes.{kind}", "tcp probe requires a port")
        r = s.resources
        for field, value, rx in (("cpu_request", r.cpu_request, _QTY_CPU), ("cpu_limit", r.cpu_limit, _QTY_CPU),
                                 ("memory_request", r.memory_request, _QTY_MEM),
                                 ("memory_limit", r.memory_limit, _QTY_MEM)):
            if value is not None and not rx.match(value):
                err(key, f"resources.{field}", f"`{value}` is not a valid Kubernetes quantity")
        mounts = set()
        for st in s.storage:
            if not st.mount_path.startswith("/"):
                err(key, "storage", f"mount path `{st.mount_path}` must be absolute")
            if st.mount_path in mounts:
                err(key, "storage", f"duplicate mount path `{st.mount_path}`")
            mounts.add(st.mount_path)
            if st.kind == "pvc":
                if not is_label(st.claim_name):
                    err(key, "storage", f"PVC for `{st.mount_path}` needs a DNS-1123 claim name")
                if not st.size or not _QTY_STORAGE.match(st.size):
                    err(key, "storage", f"PVC for `{st.mount_path}` needs a size such as 1Gi")
                if st.claim_name:
                    claims.setdefault(st.claim_name, []).append((key, st))
            elif st.kind == "omit" and not (st.reason or "").strip():
                err(key, "storage", f"omitting `{st.mount_path}` requires a reason")
    by_name = {s.name: s for s in included.values()}
    for key, s in included.items():
        for w in s.wait_for:
            dep = by_name.get(w.host)
            if dep is None or dep.name == s.name:
                err(key, "wait_for", f"waits for `{w.host}`, which is not another included service")
            elif all(p.port != w.port for p in dep.ports):
                err(key, "wait_for", f"waits for `{w.host}:{w.port}`, but that Service has no port {w.port}")
    lb_ports: dict[tuple[str, int, str], str] = {}
    for key, s in included.items():
        if s.service_type != "LoadBalancer" or not s.load_balancer_ip:
            continue
        for p in s.ports:
            other = lb_ports.setdefault((s.load_balancer_ip, p.port, p.protocol), key)
            if other != key:
                err(key, "ports", f"port {p.port}/{p.protocol} on {s.load_balancer_ip} is also used by `{other}`")
    for claim, users in claims.items():
        services = sorted({k for k, _ in users})
        sts_users = [k for k in services if included[k].kind == "StatefulSet"]
        if sts_users and len(services) > 1:
            err(None, "storage", f"claim `{claim}` is shared with a StatefulSet ({', '.join(sts_users)}); "
                                 "StatefulSets use per-pod volume claim templates")
        sizes = {st.size for _, st in users}
        if len(sizes) > 1:
            err(None, "storage", f"claim `{claim}` is declared with different sizes: {', '.join(sorted(sizes))}")
        multi_writer = len(services) > 1 or any(
            included[k].kind == "Deployment" and included[k].replicas > 1 for k in services)
        if multi_writer and all(st.access_mode in ("ReadWriteOnce", "ReadWriteOncePod") for _, st in users) \
                and not all(st.read_only for _, st in users):
            warn(None, "storage", f"claim `{claim}` is mounted by several pods ({', '.join(services)}) with a "
                                  "ReadWriteOnce access mode; use ReadWriteMany storage or co-locate the workloads")
    return {"errors": errors, "warnings": warnings}

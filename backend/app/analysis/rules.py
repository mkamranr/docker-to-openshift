"""Deterministic OpenShift compatibility rules (spec §9).

Rules inspect the declared configuration (ADM service) and, where available,
read-only runtime evidence (container/image inspect). They never invent
values: when evidence is missing the finding says so. Sensitive environment
values are never inspected (only non-sensitive effective values are).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from app.adm import schema as adm

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    category: str
    requires_approval: bool = False
    auto_fix_allowed: bool = False


@dataclass
class Hit:
    rule_id: str
    severity: str
    component: str
    description: str
    recommendation: str
    source_file: str | None = None
    source_line: int | None = None
    discriminator: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


RULES: dict[str, RuleMeta] = {m.rule_id: m for m in [
    RuleMeta("SEC-001", "Runs as root", "security", requires_approval=True),
    RuleMeta("SEC-002", "Fixed UID/GID", "security", requires_approval=True),
    RuleMeta("SEC-003", "Privileged mode", "security", requires_approval=True),
    RuleMeta("SEC-004", "Added Linux capabilities", "security", requires_approval=True),
    RuleMeta("SEC-005", "Host or shared network namespace", "security", requires_approval=True),
    RuleMeta("SEC-006", "Host or shared PID/IPC namespace", "security", requires_approval=True),
    RuleMeta("SEC-007", "Device access", "security", requires_approval=True),
    RuleMeta("SEC-008", "Security options", "security"),
    RuleMeta("SEC-009", "Requires security context beyond restricted-v2 (namespace SCC)", "security", requires_approval=True),
    RuleMeta("FS-001", "Root filesystem write locations", "filesystem"),
    RuleMeta("STO-001", "Host path mount", "storage", requires_approval=True),
    RuleMeta("STO-002", "Missing persistent storage", "storage"),
    RuleMeta("STO-003", "Volume shared between services (storage access mode)", "storage"),
    RuleMeta("STO-004", "Anonymous volume", "storage"),
    RuleMeta("NET-001", "Fixed privileged port", "network"),
    RuleMeta("NET-002", "Hardcoded IP address", "network"),
    RuleMeta("NET-003", "Service exposure required", "network"),
    RuleMeta("DEP-001", "Compose depends_on", "dependencies"),
    RuleMeta("HC-001", "Missing health check", "health"),
    RuleMeta("HC-002", "Health check disabled", "health"),
    RuleMeta("RES-001", "Missing resource requests/limits", "resources"),
    RuleMeta("CMP-001", "Unsupported or unmodelled Compose field", "compose"),
    RuleMeta("REG-001", "Registry and authentication", "registry"),
    RuleMeta("REG-002", "Mutable image tag", "registry"),
    RuleMeta("TLS-001", "Custom TLS trust", "tls"),
    RuleMeta("IMG-001", "Image architecture", "image"),
]}


@dataclass
class ServiceContext:
    model: adm.ApplicationModel
    service: adm.Service
    containers: list[dict[str, Any]] = field(default_factory=list)  # redacted ContainerObservation dicts (+ "image")
    target_architecture: str = "amd64"
    volume_users: dict[str, list[str]] = field(default_factory=dict)

    def ref(self, attr: str) -> tuple[str | None, int | None]:
        contribs = self.service.provenance.get(attr) or []
        if contribs:
            return contribs[-1].file, contribs[-1].line
        return (self.service.defined_in[0] if self.service.defined_in else None), None

    def images(self) -> list[dict[str, Any]]:
        return [c["image"] for c in self.containers if c.get("image")]


def _hit(ctx: ServiceContext, rule_id: str, severity: str, attr: str | None, description: str, recommendation: str,
         discriminator: str = "", **evidence: Any) -> Hit:
    file, line = ctx.ref(attr) if attr else ((ctx.service.defined_in[0] if ctx.service.defined_in else None), None)
    return Hit(rule_id, severity, ctx.service.name, description, recommendation, file, line, discriminator, evidence)


# ------------------------------------------------------------------ security
def _is_root(user: str) -> bool:
    return user.split(":", 1)[0].strip() in ("root", "0")


def _effective_user(ctx: ServiceContext) -> tuple[str | None, str]:
    """(user, source). Empty string means no USER configured (Docker default: root)."""
    if ctx.service.security.user:
        return ctx.service.security.user, "compose"
    for c in ctx.containers:
        if c.get("user"):
            return str(c["user"]), "runtime container"
    imgs = ctx.images()
    if imgs:
        return sorted({str(i.get("user") or "") for i in imgs})[-1], "image"
    return None, "unknown"


_REC_ROOT = ("OpenShift runs containers with an arbitrary non-root UID (restricted-v2 SCC). Verify the image works "
             "as a non-root user with group 0 write access to the paths it writes, or request an approved SCC.")


def check_user(ctx: ServiceContext) -> Iterable[Hit]:
    user, source = _effective_user(ctx)
    if user is None:
        yield _hit(ctx, "SEC-001", "medium", "user",
                   "The effective user is unknown: no `user:` in Compose and the image was not inspected. "
                   "Docker's default is root.",
                   "Inspect the image (discovery or inspect import) to confirm its USER. " + _REC_ROOT, source=source)
        return
    if user == "" or _is_root(user):
        what = "has no USER (Docker default: root)" if user == "" else f"runs as `{user}`"
        yield _hit(ctx, "SEC-001", "high", "user", f"The container {what} (source: {source}).", _REC_ROOT,
                   user=user or None, source=source)
        return
    if user.split(":", 1)[0].isdigit():
        desc = f"The container expects a fixed UID `{user}` (source: {source})."
    else:
        desc = f"The container runs as named user `{user}` (source: {source}), resolved to a fixed UID inside the image."
    yield _hit(ctx, "SEC-002", "medium", "user", desc,
               "Validate operation with the target namespace UID range; OpenShift assigns an arbitrary UID. "
               "Ensure required paths are group-0 writable or request an approved SCC.", user=user, source=source)


def check_privileged(ctx: ServiceContext) -> Iterable[Hit]:
    runtime = [c.get("name") for c in ctx.containers if c.get("privileged")]
    if ctx.service.security.privileged or runtime:
        suffix = " (observed at runtime only)" if runtime and not ctx.service.security.privileged else ""
        yield _hit(ctx, "SEC-003", "critical", "privileged", f"The service runs in privileged mode{suffix}.",
                   "Privileged containers require the `privileged` SCC. Identify the specific need (devices, "
                   "capabilities, sysctls) and remove privileged mode, or obtain explicit security approval.",
                   runtime_containers=runtime)


_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH",
                   "SYS_TIME", "SYS_BOOT", "MAC_ADMIN", "MAC_OVERRIDE", "BPF", "PERFMON", "SYS_RESOURCE"}


def check_capabilities(ctx: ServiceContext) -> Iterable[Hit]:
    caps = list(dict.fromkeys(c.upper().removeprefix("CAP_") for c in ctx.service.security.cap_add))
    for c in ctx.containers:
        for cap in c.get("cap_add") or []:
            cap = str(cap).upper().removeprefix("CAP_")
            if cap not in caps:
                caps.append(cap)
    for cap in caps:
        yield _hit(ctx, "SEC-004", "high" if cap in _DANGEROUS_CAPS else "medium", "cap_add",
                   f"The service adds the Linux capability `{cap}`.",
                   "restricted-v2 drops all capabilities except NET_BIND_SERVICE and allows none to be added. "
                   "Remove the capability or request a custom SCC with approval.", discriminator=cap, capability=cap)


def check_namespaces(ctx: ServiceContext) -> Iterable[Hit]:
    sec = ctx.service.security
    mode = sec.network_mode or next((c.get("network_mode") for c in ctx.containers
                                     if c.get("network_mode") == "host"), None)
    if mode == "host":
        yield _hit(ctx, "SEC-005", "high", "network_mode", "The service uses the host network (`network_mode: host`).",
                   "Host networking requires the `hostnetwork` SCC. Prefer a Service and container ports.",
                   discriminator="host")
    elif mode and (mode.startswith("service:") or mode.startswith("container:")):
        yield _hit(ctx, "SEC-005", "medium", "network_mode",
                   f"The service shares another container's network namespace (`{mode}`).",
                   "Containers sharing a network namespace must run in the same pod (sidecar). Plan them together.",
                   discriminator=mode)
    for attr in ("pid", "ipc"):
        val = getattr(sec, attr)
        if not val:
            continue
        if val == "host":
            yield _hit(ctx, "SEC-006", "high", attr, f"The service uses the host {attr.upper()} namespace (`{attr}: host`).",
                       f"Host {attr.upper()} requires a privileged SCC. Remove it or obtain explicit approval.",
                       discriminator=attr)
        elif val not in ("private", "shareable"):
            yield _hit(ctx, "SEC-006", "medium", attr, f"The service shares the {attr.upper()} namespace (`{attr}: {val}`).",
                       "Shared namespaces require co-locating containers in one pod.", discriminator=attr)


def check_devices(ctx: ServiceContext) -> Iterable[Hit]:
    for dev in ctx.service.security.devices:
        yield _hit(ctx, "SEC-007", "high", "devices", f"The service requires host device `{dev}`.",
                   "Device access needs a privileged SCC or a device plugin. Confirm the requirement with the platform team.",
                   discriminator=dev, device=dev)


def check_security_opt(ctx: ServiceContext) -> Iterable[Hit]:
    for opt in ctx.service.security.security_opt:
        weak = any(w in opt for w in ("unconfined", "label:disable", "label=disable", "no-new-privileges:false",
                                      "no-new-privileges=false"))
        yield _hit(ctx, "SEC-008", "medium" if weak else "info", "security_opt",
                   f"The service sets security option `{opt}`.",
                   "Docker security options do not translate to OpenShift; SCCs and seccomp profiles control this. "
                   + ("Unconfined profiles require approval." if weak else "Review whether it is still needed."),
                   discriminator=opt)


# ---------------------------------------------------------------- filesystem
def check_filesystem(ctx: ServiceContext) -> Iterable[Hit]:
    writable = [v.target for v in ctx.service.volumes if not v.read_only]
    if ctx.service.security.read_only_root_fs:
        yield _hit(ctx, "FS-001", "info", "read_only", "The service already uses a read-only root filesystem.",
                   "Keep `readOnlyRootFilesystem: true`; provide writable paths via emptyDir/PVC: "
                   + (", ".join(writable) or "none declared") + ".", writable_paths=writable)
    else:
        yield _hit(ctx, "FS-001", "low", None,
                   "The root filesystem is writable. With an arbitrary UID, writes to image paths owned by a fixed "
                   "user will fail at runtime.",
                   "Identify write locations (logs, caches, PID/temp files) and mount emptyDir/PVC there, or make them "
                   "group-0 writable in the image. Declared writable mounts: " + (", ".join(writable) or "none") + ".",
                   writable_paths=writable)


# ------------------------------------------------------------------- storage
_CRITICAL_HOST_PATHS = ("/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd", "/run/containerd")
_SYSTEM_HOST_PATHS = ("/proc", "/sys", "/dev", "/etc", "/var/lib/docker", "/boot", "/lib/modules", "/root")
_CONFIG_EXT = re.compile(r"\.(conf|cfg|ini|ya?ml|json|xml|properties|toml|env|crt|pem|key|cert|txt|sh|lua|js)$", re.I)


def _under(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def check_host_paths(ctx: ServiceContext) -> Iterable[Hit]:
    for v in ctx.service.volumes:
        if v.type != "bind" or not v.source:
            continue
        src = v.source
        kind = "file" if _CONFIG_EXT.search(src) else "directory"
        common = dict(discriminator=v.target, source=src, target=v.target)
        if not src.startswith("/"):
            yield _hit(ctx, "STO-001", "medium", "volumes", f"The service bind-mounts project {kind} `{src}` at `{v.target}`.",
                       "Package this content as a ConfigMap/Secret (files) or a PVC (data directories). The source "
                       "content is part of the project snapshot.", **common)
        elif _under(src, _CRITICAL_HOST_PATHS):
            yield _hit(ctx, "STO-001", "critical", "volumes", f"The service mounts the container runtime socket `{src}`.",
                       "Access to the container runtime socket grants node-level control and is not available in "
                       "OpenShift. Redesign this function (e.g. the Kubernetes API with a scoped ServiceAccount).", **common)
        elif _under(src, _SYSTEM_HOST_PATHS):
            yield _hit(ctx, "STO-001", "high", "volumes", f"The service mounts host system path `{src}` at `{v.target}`.",
                       "hostPath volumes require a privileged SCC. Replace with ConfigMap/Secret/PVC or obtain approval.",
                       **common)
        else:
            yield _hit(ctx, "STO-001", "high", "volumes", f"The service bind-mounts host {kind} `{src}` at `{v.target}`.",
                       ("Provide this file through a ConfigMap or Secret." if kind == "file" else
                        "Replace the hostPath with a PVC and migrate the data.") + " hostPath is not allowed by restricted-v2.",
                       **common)


_DATA_DIRS: dict[str, tuple[str, ...]] = {
    "postgres": ("/var/lib/postgresql/data", "/var/lib/postgresql"),
    "postgis": ("/var/lib/postgresql/data", "/var/lib/postgresql"),
    "mysql": ("/var/lib/mysql",), "mariadb": ("/var/lib/mysql",), "percona": ("/var/lib/mysql",),
    "mongo": ("/data/db",), "redis": ("/data",), "valkey": ("/data",),
    "elasticsearch": ("/usr/share/elasticsearch/data",), "opensearch": ("/usr/share/opensearch/data",),
    "rabbitmq": ("/var/lib/rabbitmq",), "minio": ("/data",), "influxdb": ("/var/lib/influxdb", "/var/lib/influxdb2"),
    "cassandra": ("/var/lib/cassandra",), "zookeeper": ("/data", "/datalog"), "etcd": ("/etcd-data",),
    "neo4j": ("/data",), "couchdb": ("/opt/couchdb/data",), "clickhouse": ("/var/lib/clickhouse",),
}


def _repo_name(ref: str | None) -> str:
    if not ref:
        return ""
    last = ref.split("@", 1)[0].rsplit("/", 1)[-1]
    return last.split(":", 1)[0].lower()


def _covers(target: str, path: str) -> bool:
    t = target.rstrip("/") or "/"
    return path == t or path.startswith(t + "/") or t.startswith(path + "/")


def check_persistent_storage(ctx: ServiceContext) -> Iterable[Hit]:
    repo = _repo_name(ctx.service.image.declared_reference or next(
        (c.get("image_reference") for c in ctx.containers if c.get("image_reference")), None))
    persistent = [v.target for v in ctx.service.volumes if v.type in ("volume", "bind")]
    for key, dirs in _DATA_DIRS.items():
        if repo.startswith(key):
            if not any(_covers(t, d) for t in persistent for d in dirs):
                yield _hit(ctx, "STO-002", "high", "volumes",
                           f"`{repo}` normally stores data in {', '.join(dirs)}, but no persistent volume covers it.",
                           "Add a PVC for the data directory. Without it data is lost when the pod restarts.",
                           discriminator=key, expected_paths=list(dirs))
            break
    for img in ctx.images():
        for path in img.get("volumes") or []:
            if not any(_covers(t, path) for t in persistent):
                yield _hit(ctx, "STO-002", "medium", "volumes",
                           f"The image declares VOLUME `{path}` but the service mounts no persistent volume there.",
                           "Decide whether the path holds data that must survive restarts; if so, map it to a PVC.",
                           discriminator=f"image:{path}", path=path)


def check_shared_volumes(ctx: ServiceContext) -> Iterable[Hit]:
    for v in ctx.service.volumes:
        if v.type == "volume" and v.source:
            others = [u for u in ctx.volume_users.get(v.source, []) if u != ctx.service.name]
            if others:
                yield _hit(ctx, "STO-003", "medium", "volumes",
                           f"Named volume `{v.source}` is shared with: {', '.join(others)}.",
                           "Sharing a volume across pods requires ReadWriteMany storage or co-locating the containers. "
                           "Confirm the storage class supports the access mode.", discriminator=v.source, volume=v.source)
        elif v.type == "anonymous":
            yield _hit(ctx, "STO-004", "low", "volumes", f"Anonymous volume at `{v.target}`.",
                       "Anonymous volumes map to emptyDir (data lost on pod restart). Use a PVC if the data matters.",
                       discriminator=v.target, target=v.target)


# ------------------------------------------------------------------- network
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def _real_ip(text: str) -> str | None:
    for m in _IPV4.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified):
            return str(ip)
    return None


def _port_num(target: int | str) -> int | None:
    try:
        return int(str(target).split("-", 1)[0])
    except ValueError:
        return None


def check_ports(ctx: ServiceContext) -> Iterable[Hit]:
    seen: set[int] = set()
    for p in ctx.service.ports:
        n = _port_num(p.target)
        if n is not None and n < 1024 and n not in seen:
            seen.add(n)
            yield _hit(ctx, "NET-001", "medium", "ports", f"The container listens on privileged port {n}.",
                       "Non-root containers cannot bind ports below 1024 under restricted-v2. Configure the "
                       "application to listen on a port ≥ 1024 and map it in the Service.", discriminator=str(n), port=n)
    published = [p.raw for p in ctx.service.ports if p.published]
    if published:
        yield _hit(ctx, "NET-003", "info", "ports", f"The service publishes host ports: {', '.join(published)}.",
                   "Host port publishing is not preserved. Choose the exposure: ClusterIP Service (internal), "
                   "Route (HTTP/TLS), or NodePort/LoadBalancer with approval.", published=published)


def check_hardcoded_ips(ctx: ServiceContext) -> Iterable[Hit]:
    for net, addrs in ctx.service.static_addresses.items():
        for a in addrs:
            yield _hit(ctx, "NET-002", "medium", "networks", f"Static address `{a}` on network `{net}`.",
                       "Pod IPs are dynamic. Use the Kubernetes Service DNS name instead.", discriminator=f"static:{a}",
                       network=net, address=a)
    extra = ctx.service.unmodelled_attributes.get("extra_hosts")
    if isinstance(extra, dict):
        entries = [(str(k), str(v)) for k, v in extra.items()]
    else:
        entries = [(str(e).split(":", 1)[0], str(e).split(":", 1)[1] if ":" in str(e) else "") for e in (extra or [])]
    for host, ip in entries:
        yield _hit(ctx, "NET-002", "low", "extra_hosts", f"Static host entry `{host}` → `{ip}`.",
                   "Translate to pod `hostAliases` only if the address is stable and reachable from the cluster; "
                   "prefer DNS.", discriminator=f"extra_hosts:{host}", host=host, address=ip)
    for name, var in ctx.service.environment.items():
        if var.is_sensitive or var.effective_index is None:
            continue
        d = var.definitions[var.effective_index]
        ip = _real_ip(d.resolved_value or "")
        if ip:
            yield Hit("NET-002", "medium", ctx.service.name,
                      f"Environment variable `{name}` contains a hardcoded IP address `{ip}`.",
                      "Replace with a DNS name resolvable from the cluster (e.g. the target Service name) through a "
                      "target override.", d.source_file, d.source_line, f"env:{name}", {"variable": name, "address": ip})


def check_depends_on(ctx: ServiceContext) -> Iterable[Hit]:
    for dep in ctx.service.depends_on:
        gated = dep.condition in ("service_healthy", "service_completed_successfully")
        extra = ("completion gates map to a Job or init container; " if dep.condition == "service_completed_successfully"
                 else "")
        yield _hit(ctx, "DEP-001", "medium" if gated else "low", "depends_on",
                   f"`depends_on: {dep.service}` (condition `{dep.condition}`).",
                   "Kubernetes does not order pod startup; the application must retry connections. " + extra
                   + "Readiness gating relies on readiness probes on the dependency.",
                   discriminator=dep.service, depends_on=dep.service, condition=dep.condition)


def check_health(ctx: ServiceContext) -> Iterable[Hit]:
    hc = ctx.service.healthcheck
    if hc is not None and hc.disabled:
        yield _hit(ctx, "HC-002", "low", "healthcheck", "The health check is explicitly disabled.",
                   "No probes will be generated. Add readiness/liveness probes only from explicit evidence.")
        return
    if hc is None and not any(c.get("healthcheck") for c in ctx.containers):
        yield _hit(ctx, "HC-001", "medium", None,
                   "No health check is declared" + (" or observed at runtime" if ctx.containers else "") + ".",
                   "Probes will not be invented. Provide evidence (an HTTP endpoint, TCP port or command) to configure "
                   "readiness/liveness probes during planning.")


def check_resources(ctx: ServiceContext) -> Iterable[Hit]:
    r = ctx.service.resources
    missing = [n for n, v in (("memory limit", r.memory_limit), ("CPU limit", r.cpu_limit),
                              ("memory request", r.memory_reservation), ("CPU request", r.cpu_reservation)) if not v]
    if missing:
        runtime_mem = [c.get("memory_limit") for c in ctx.containers if c.get("memory_limit")]
        yield _hit(ctx, "RES-001", "medium" if "memory limit" in missing else "low", "deploy",
                   f"Missing resource settings: {', '.join(missing)}.",
                   "Namespaces often enforce quotas/LimitRanges. Set requests and limits during planning based on "
                   "observed usage.", missing=missing, runtime_memory_limits=runtime_mem)


# ------------------------------------------------------------- compose fields
_FIELD_SEVERITY: dict[str, tuple[str, str]] = {
    "sysctls": ("high", "Unsafe sysctls require cluster configuration and an SCC allowing them."),
    "userns_mode": ("high", "User namespace modes are not configurable per pod in OpenShift."),
    "gpus": ("high", "GPU access needs the GPU operator / device plugin and resource requests."),
    "cgroup_parent": ("medium", "Not supported; remove it."),
    "cgroup": ("medium", "Not supported; remove it."),
    "ulimits": ("medium", "Per-container ulimits cannot be set in a pod spec; verify node defaults suffice."),
    "external_links": ("medium", "Links to containers outside the project must become Service DNS names."),
    "volumes_from": ("medium", "Share volumes through explicit PVCs or co-locate containers in one pod."),
    "group_add": ("medium", "Use `supplementalGroups` in the pod security context, subject to SCC."),
    "mac_address": ("medium", "Fixed MAC addresses are not supported."),
    "oom_kill_disable": ("medium", "Not supported in Kubernetes."),
    "storage_opt": ("medium", "Not supported; use PVC sizing."),
    "isolation": ("medium", "Not supported."),
    "runtime": ("medium", "Runtime classes need cluster configuration (RuntimeClass)."),
    "credential_spec": ("medium", "Windows credential specs are not supported."),
    "extra_hosts": ("low", "Translate to pod `hostAliases` if needed."),
    "dns": ("low", "Use pod `dnsConfig` only if cluster DNS is insufficient."),
    "dns_search": ("low", "Use pod `dnsConfig` only if needed."),
    "dns_opt": ("low", "Use pod `dnsConfig` only if needed."),
    "tmpfs": ("low", "Map to an emptyDir with `medium: Memory`."),
    "shm_size": ("low", "Map to an emptyDir with `medium: Memory` mounted at /dev/shm."),
    "init": ("low", "No init process is injected by default; verify signal handling and zombie reaping."),
    "links": ("low", "Links are replaced by Service DNS names."),
    "container_name": ("low", "Pod names are generated; clients must use the Service name."),
    "hostname": ("low", "Pod hostnames are generated; use a StatefulSet for stable names."),
    "domainname": ("low", "Not supported per pod; use DNS."),
    "logging": ("low", "Logs go to stdout/stderr and the cluster logging stack; drivers are not used."),
    "pids_limit": ("low", "Configured at node level."),
    "oom_score_adj": ("low", "Not supported per container."),
    "mem_swappiness": ("low", "Not supported."),
    "memswap_limit": ("low", "Swap is not configurable per container."),
    "cpu_shares": ("low", "Map to CPU requests."),
    "cpu_quota": ("low", "Map to CPU limits."),
    "cpu_period": ("low", "Map to CPU limits."),
    "cpuset": ("low", "CPU pinning needs node configuration."),
    "blkio_config": ("low", "Not supported."),
    "stop_signal": ("info", "Configure via the image or a preStop hook if the default SIGTERM is not handled."),
    "stop_grace_period": ("info", "Map to `terminationGracePeriodSeconds`."),
    "secrets": ("info", "Compose secrets map to Kubernetes Secrets mounted as files."),
    "configs": ("info", "Compose configs map to ConfigMaps mounted as files."),
    "platform": ("info", "See the image architecture rule."),
    "pull_policy": ("info", "Images are transferred to the target registry; set imagePullPolicy in planning."),
    "scale": ("info", "Map to Deployment replicas."),
    "attach": ("info", "Not applicable."),
    "develop": ("info", "Development-only; ignored."),
    "post_start": ("info", "Map to a postStart lifecycle hook if required."),
    "pre_stop": ("info", "Map to a preStop lifecycle hook if required."),
    "stdin_open": ("info", "Interactive containers are unusual in OpenShift; verify."),
    "tty": ("info", "Usually unnecessary in OpenShift."),
    "annotations": ("info", "Container annotations may map to pod annotations."),
}


def check_unsupported_fields(ctx: ServiceContext) -> Iterable[Hit]:
    for key in sorted(ctx.service.unmodelled_attributes):
        sev, rec = _FIELD_SEVERITY.get(key, ("low", "This field is not modelled by the platform; review it manually."))
        yield _hit(ctx, "CMP-001", sev, key, f"Compose field `{key}` has no direct OpenShift equivalent.", rec,
                   discriminator=key, field=key)


# ------------------------------------------------------------------ registry
def split_image_ref(ref: str) -> tuple[str, str, str | None, str | None]:
    """(registry, repository, tag, digest); registry is 'docker.io' when implicit."""
    name, _, digest = ref.partition("@")
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first, rest
    else:
        registry, repo = "docker.io", name
    tag = None
    if ":" in repo.rsplit("/", 1)[-1]:
        repo, tag = repo.rsplit(":", 1)
    return registry, repo, tag, digest or None


def check_registry(ctx: ServiceContext) -> Iterable[Hit]:
    ref = ctx.service.image.declared_reference
    if not ref or "${" in ref:
        return
    registry, repo, tag, digest = split_image_ref(ref)
    yield _hit(ctx, "REG-001", "info", "image", f"Image `{ref}` comes from registry `{registry}`.",
               "The image is transferred unchanged to the target registry (never rebuilt). Source registry credentials "
               "are needed only for export; the target namespace needs a pull secret for the target registry.",
               registry=registry, repository=repo)
    if not digest and (tag is None or tag == "latest"):
        digests = sorted({d for c in ctx.containers for d in ((c.get("image") or {}).get("repo_digests") or [])})
        yield _hit(ctx, "REG-002", "medium", "image", f"Image `{ref}` uses a mutable tag (`{tag or 'latest'}`).",
                   "Pin the migrated image by digest so the deployed image is exactly the one that ran on the source."
                   + (f" Observed runtime digest(s): {', '.join(digests)}." if digests else ""),
                   tag=tag or "latest", runtime_digests=digests)


_CA_ENV = re.compile(r"(^|_)(CA|CACERT|CA_BUNDLE|CA_FILE|CA_PATH|TRUSTSTORE|TRUST_STORE)($|_)|^SSL_CERT_(FILE|DIR)$|"
                     r"^NODE_EXTRA_CA_CERTS$|^REQUESTS_CA_BUNDLE$|^CURL_CA_BUNDLE$", re.I)
_CA_PATHS = ("/etc/ssl", "/etc/pki", "/usr/local/share/ca-certificates", "/usr/share/ca-certificates",
             "/etc/ca-certificates")


def check_tls(ctx: ServiceContext) -> Iterable[Hit]:
    for name, var in ctx.service.environment.items():
        if _CA_ENV.search(name) and var.definitions:
            d = var.definitions[var.effective_index] if var.effective_index is not None else var.definitions[-1]
            yield Hit("TLS-001", "medium", ctx.service.name, f"Environment variable `{name}` configures custom TLS trust.",
                      "Provide the CA bundle in the target (ConfigMap, e.g. with the cluster's trusted-CA injection) "
                      "and confirm the path it points to exists in the pod.", d.source_file, d.source_line,
                      f"env:{name}", {"variable": name})
    for v in ctx.service.volumes:
        if _under(v.target, _CA_PATHS):
            yield _hit(ctx, "TLS-001", "medium", "volumes", f"A volume mounts trust material at `{v.target}`.",
                       "Provide the certificates via a ConfigMap/Secret; consider the cluster-wide trusted CA bundle.",
                       discriminator=f"mount:{v.target}", target=v.target)


# --------------------------------------------------------------------- image
def check_architecture(ctx: ServiceContext) -> Iterable[Hit]:
    platform = ctx.service.unmodelled_attributes.get("platform")
    if isinstance(platform, str) and "/" in platform:
        arch = platform.split("/")[1]
        if arch != ctx.target_architecture:
            yield _hit(ctx, "IMG-001", "high", "platform",
                       f"Compose requests platform `{platform}` but the target architecture is `{ctx.target_architecture}`.",
                       "The image cannot run on the target nodes unless a matching variant exists. Images are never rebuilt.",
                       discriminator="platform", platform=platform)
    archs = sorted({str(i.get("architecture")) for i in ctx.images() if i.get("architecture")})
    if not archs:
        yield _hit(ctx, "IMG-001", "info", "image", "The image architecture has not been verified (no image inspection).",
                   f"Inspect the image to confirm it is built for `{ctx.target_architecture}`.", discriminator="unverified")
        return
    for arch in archs:
        if arch != ctx.target_architecture:
            yield _hit(ctx, "IMG-001", "high", "image",
                       f"The running image is built for `{arch}`; the target architecture is `{ctx.target_architecture}`.",
                       "This image will not run on the target nodes. Obtain a matching image variant; images are never "
                       "rebuilt.", discriminator=f"arch:{arch}", architecture=arch)


CHECKS: list[Callable[[ServiceContext], Iterable[Hit]]] = [
    check_user, check_privileged, check_capabilities, check_namespaces, check_devices, check_security_opt,
    check_filesystem, check_host_paths, check_persistent_storage, check_shared_volumes, check_ports,
    check_hardcoded_ips, check_depends_on, check_health, check_resources, check_unsupported_fields,
    check_registry, check_tls, check_architecture,
]

_SCC_TRIGGERS = {("SEC-001", "high"), ("SEC-003", "critical"), ("SEC-004", "high"), ("SEC-004", "medium"),
                 ("SEC-005", "high"), ("SEC-006", "high"), ("SEC-007", "high"), ("STO-001", "high"),
                 ("STO-001", "critical")}


def check_service(ctx: ServiceContext) -> list[Hit]:
    hits: list[Hit] = []
    for check in CHECKS:
        hits.extend(check(ctx))
    triggers = sorted({h.rule_id for h in hits if (h.rule_id, h.severity) in _SCC_TRIGGERS})
    if triggers:
        hits.append(_hit(ctx, "SEC-009", "high", None,
                         "This service cannot run under the default restricted-v2 SCC (triggered by "
                         + ", ".join(triggers) + ").",
                         "Remediate the triggering findings or request an approved custom SCC bound to a dedicated "
                         "ServiceAccount in the target namespace.", triggered_by=triggers))
    return hits

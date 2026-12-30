"""Deterministic manifest renderer (spec §10.4). Pure function of (plan, environment mapping, metadata).

* Same input -> byte-identical files and digest (no timestamps, stable ordering).
* Secrets are never rendered: Secret manifests carry PLACEHOLDER values and are flagged, so a
  package can be downloaded safely; real values are provisioned from the secret store at deploy time.
  Placeholder Secrets are NOT listed in kustomization.yaml: `oc apply -k` must never overwrite a
  provisioned Secret with placeholders. They are templates for the operator (see secret-templates).
* Output targets the OpenShift restricted-v2 SCC (non-root, no privilege escalation, all capabilities dropped).
* LLM output is never an input here.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal

import yaml

from . import k8s
from .plan import MigrationPlan, Probe, ServicePlan, StoragePlan

RENDERER_VERSION = "cmp-renderer/2"
PLACEHOLDER = "__CMP_PLACEHOLDER__"
MANAGED_BY = "container-migration-platform"
ANN = "migration.cmp.io"


@dataclass(frozen=True)
class EnvEntry:
    """Effective environment variable of one service, as mapped to the target (values non-sensitive only)."""

    name: str
    target: Literal["configmap", "secret", "existing_secret", "existing_configmap", "omit"]
    value: str | None = None  # only for configmap targets; never set for secrets
    reference_name: str | None = None
    reference_key: str | None = None
    unresolved: bool = False
    reason: str | None = None


@dataclass
class RenderResult:
    files: dict[str, str]
    warnings: list[dict[str, Any]] = field(default_factory=list)
    digest: str = ""


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:  # repeated label maps are written out, not as &id001 anchors
        return True


def _str_presenter(dumper: yaml.SafeDumper, data: str) -> yaml.Node:
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_presenter)


def _yaml(doc: dict[str, Any]) -> str:
    return yaml.dump(doc, Dumper=_Dumper, sort_keys=False, default_flow_style=False, allow_unicode=True, width=4096)


def _labels(plan: MigrationPlan, s: ServicePlan) -> dict[str, str]:
    return {"app.kubernetes.io/name": s.name, "app.kubernetes.io/part-of": plan.app_name,
            "app.kubernetes.io/managed-by": MANAGED_BY}


def _selector(plan: MigrationPlan, s: ServicePlan) -> dict[str, str]:
    return {"app.kubernetes.io/name": s.name, "app.kubernetes.io/part-of": plan.app_name}


def _meta(name: str, plan: MigrationPlan, labels: dict[str, str], annotations: dict[str, str] | None = None) -> dict:
    m: dict[str, Any] = {"name": name, "namespace": plan.namespace, "labels": labels}
    if annotations:
        m["annotations"] = annotations
    return m


def _comment(text: str) -> str:
    return "".join(f"# {line}".rstrip() + "\n" if not line.startswith("#") else line + "\n"
                   for line in text.split("\n"))


def _join(parts: list[tuple[str | None, dict[str, Any] | None]]) -> str:
    """Multi-document YAML: each object preceded by its comment; a leading comment-only part is a file header."""
    out: list[str] = []
    for i, (comment, doc) in enumerate(parts):
        chunk = _comment(comment) if comment else ""
        if doc is not None:
            chunk += _yaml(doc)
        if out and doc is not None:
            out.append("---\n")
        elif out:
            out.append("\n")
        out.append(chunk)
    return "".join(out)


def _probe(p: Probe) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if p.type == "exec":
        out["exec"] = {"command": list(p.command or [])}
    elif p.type == "http":
        out["httpGet"] = {"path": p.path, "port": p.port}
    else:
        out["tcpSocket"] = {"port": p.port}
    for key, val in (("initialDelaySeconds", p.initial_delay_seconds), ("periodSeconds", p.period_seconds),
                     ("timeoutSeconds", p.timeout_seconds), ("failureThreshold", p.failure_threshold)):
        if val is not None:
            out[key] = val
    return out


PG_DATA = "/var/lib/postgresql/data"
INTERNAL_REGISTRY = "image-registry.openshift-image-registry.svc:5000/"
LB_IP_PLACEHOLDER = "CHANGE_ME_METALLB_IP"
# Init container script (replaces compose `depends_on`): waits until host:port accepts TCP connections, using
# whatever the service's own image has (python, nc or bash). Arguments: $1 host, $2 port.
WAIT_SCRIPT = """host="$1" port="$2" i=0
while [ "$i" -lt 120 ]; do
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()' "$host" "$port" 2>/dev/null && exit 0
  elif command -v python >/dev/null 2>&1; then
    python -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()' "$host" "$port" 2>/dev/null && exit 0
  elif command -v nc >/dev/null 2>&1; then
    nc -z -w 3 "$host" "$port" 2>/dev/null && exit 0
  elif command -v bash >/dev/null 2>&1; then
    bash -c ': < "/dev/tcp/$0/$1"' "$host" "$port" 2>/dev/null && exit 0
  else
    echo "no python, nc or bash in this image: cannot wait for $host:$port"; exit 1
  fi
  i=$((i + 1)); sleep 5
done
echo "$host:$port not reachable after 10 minutes"; exit 1
"""


def _is_postgres(s: ServicePlan) -> bool:
    ref = (s.source_image or s.image or "").rsplit("/", 1)[-1]
    return ref.split(":", 1)[0].split("@", 1)[0] in ("postgres", "postgresql", "postgis")


def _volume_name(st: StoragePlan, index: int) -> str:
    if st.kind == "pvc" and st.claim_name:
        return st.claim_name
    return f"scratch-{index}"


class _Renderer:
    def __init__(self, plan: MigrationPlan, env: dict[str, list[EnvEntry]], metadata: dict[str, Any]):
        self.plan, self.env, self.metadata = plan, env, metadata
        self.files: dict[str, str] = {}
        self.resources: list[str] = []
        self.warnings: list[dict[str, Any]] = []
        self.claims: dict[str, StoragePlan] = {}
        self.env_summary: dict[str, list[dict[str, Any]]] = {}
        # single layout
        self.docs: list[tuple[str | None, dict[str, Any]]] = []
        self.secret_docs: list[tuple[str | None, dict[str, Any]]] = []
        self.app_secret = f"{plan.app_name}-env"[:63]
        self.app_secret_keys: set[str] = set()
        self.secret_users: dict[str, int] = {}
        self.code_claims: dict[str, tuple[StoragePlan, str]] = {}  # claim -> (storage, image of first user)
        # steps layout: (category, tier, comment, object)
        self.step_docs: list[tuple[str, str | None, str | None, dict[str, Any]]] = []

    def warn(self, code: str, service: str | None, message: str) -> None:
        self.warnings.append({"code": code, "service": service, "message": message})

    @property
    def single(self) -> bool:
        return self.plan.layout == "single"

    @property
    def steps(self) -> bool:
        return self.plan.layout == "steps"

    @property
    def flat(self) -> bool:
        """Hand-written style (single and steps): inline values, one application Secret, code loader pod."""
        return self.plan.layout in ("single", "steps")

    def add(self, path: str, doc: dict[str, Any], *, in_kustomization: bool = True, comment: str | None = None,
            tier: str | None = None) -> None:
        if self.steps:
            # Grouped into numbered step files later: (category from the path, service tier, comment, object).
            self.step_docs.append((path.split("/", 1)[0], tier, comment, doc))
            return
        if self.single:
            # One applyable file; placeholder Secrets go to their own template file; the Namespace is a step
            # in the header instead (creating it needs more rights than applying into it).
            if doc.get("kind") == "Namespace":
                return
            target = self.secret_docs if doc.get("kind") == "Secret" else self.docs
            target.append((comment, doc))
            return
        self.files[f"openshift/{path}"] = _yaml(doc)
        if in_kustomization:
            self.resources.append(path)

    def secret_key(self, service: str, name: str) -> str:
        """Key in the application Secret: the variable name, prefixed only when several services use it."""
        return name if self.secret_users.get(name, 0) <= 1 else f"{service}.{name}"

    # ------------------------------------------------------------ environment
    def environment(self, s: ServicePlan) -> tuple[list[dict], list[dict]]:
        config: dict[str, str] = {}
        secret_keys: list[str] = []
        env: list[dict[str, Any]] = []
        summary: list[dict[str, Any]] = []
        for e in sorted(self.env.get(s.source_service, []), key=lambda x: x.name):
            entry = {"name": e.name, "target": e.target}
            if e.target == "omit":
                entry["reason"] = e.reason
            elif e.target in ("existing_secret", "existing_configmap"):
                ref = "secretKeyRef" if e.target == "existing_secret" else "configMapKeyRef"
                env.append({"name": e.name, "valueFrom": {ref: {"name": e.reference_name,
                                                                "key": e.reference_key or e.name}}})
                entry["reference"] = f"{e.reference_name}/{e.reference_key or e.name}"
            elif not k8s.ENV_KEY.match(e.name):
                entry["target"] = "omit"
                entry["reason"] = "name is not a valid ConfigMap/Secret key"
                self.warn("ENV_NAME_INVALID", s.source_service,
                          f"`{e.name}` cannot be stored in a ConfigMap/Secret key; it is not rendered")
            elif e.target == "secret":
                secret_keys.append(e.name)
                if self.flat:
                    key = self.secret_key(s.source_service, e.name)
                    self.app_secret_keys.add(key)
                    env.append({"name": e.name, "valueFrom": {"secretKeyRef": {"name": self.app_secret, "key": key}}})
                    entry["reference"] = f"{self.app_secret}/{key}"
            elif e.unresolved or e.value is None:
                entry["target"] = "omit"
                entry["reason"] = "unresolved in the source"
                self.warn("ENV_UNRESOLVED", s.source_service,
                          f"`{e.name}` has no value in the source and is not rendered; set a target override")
            elif self.flat:
                # Inline value. `$(NAME)` would be expanded by Kubernetes; `$$(` keeps it literal.
                env.append({"name": e.name, "value": e.value.replace("$(", "$$(")})
                entry["target"] = "inline"
            else:
                config[e.name] = e.value
            summary.append(entry)
        self.env_summary[s.source_service] = summary
        if self.flat:
            return [], env

        env_from: list[dict[str, Any]] = []
        labels = _labels(self.plan, s)
        if config:
            name = f"{s.name}-config"
            self.add(f"configuration/{name}.yaml", {
                "apiVersion": "v1", "kind": "ConfigMap", "metadata": _meta(name, self.plan, labels),
                "data": dict(sorted(config.items()))})
            env_from.append({"configMapRef": {"name": name}})
        if secret_keys:
            name = f"{s.name}-secret"
            self.add(f"secret-templates/{name}.yaml", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": _meta(name, self.plan, labels, {
                    f"{ANN}/placeholder": "true",
                    f"{ANN}/provisioning": "values are provisioned from the platform secret store at deployment; "
                                           "never commit real values to this file"}),
                "type": "Opaque", "stringData": {k: PLACEHOLDER for k in sorted(secret_keys)}},
                in_kustomization=False)
            env_from.append({"secretRef": {"name": name}})
            self.warn("SECRET_PLACEHOLDER", s.source_service,
                      f"Secret `{name}` ({len(secret_keys)} key(s)) is a placeholder template outside the kustomization; "
                      "provision it in the namespace before deploying")
        return env_from, env

    # ---------------------------------------------------------------- workloads
    def pod_spec(self, s: ServicePlan, restart_policy: str | None) -> tuple[dict[str, Any], list[StoragePlan]]:
        env_from, env = self.environment(s)
        if self.flat and _is_postgres(s) and not any(e["name"] == "PGDATA" for e in env) and any(
                st.kind == "pvc" and st.mount_path.rstrip("/") == PG_DATA for st in s.storage):
            # A fresh volume can contain lost+found, which initdb refuses: keep the cluster in a subfolder.
            env.append({"name": "PGDATA", "value": f"{PG_DATA}/pgdata"})
            env.sort(key=lambda x: x["name"])
            self.warn("PGDATA_SUBFOLDER", s.source_service, f"PGDATA set to {PG_DATA}/pgdata (lost+found on new "
                      "volumes); copy existing data into that subfolder")
        container: dict[str, Any] = {"name": s.name, "image": s.image}
        if self.flat:
            container["imagePullPolicy"] = "IfNotPresent"
        if s.command is not None:
            container["command"] = list(s.command)
        if s.args is not None:
            container["args"] = list(s.args)
        if s.working_dir:
            container["workingDir"] = s.working_dir
        if s.ports:
            container["ports"] = [{"name": p.name, "containerPort": p.target_port, "protocol": p.protocol}
                                  for p in s.ports]
        if env_from:
            container["envFrom"] = env_from
        if env:
            container["env"] = env
        for key, p in (("readinessProbe", s.probes.readiness), ("livenessProbe", s.probes.liveness),
                       ("startupProbe", s.probes.startup)):
            if p is not None:
                container[key] = _probe(p)
        res: dict[str, dict[str, str]] = {}
        r = s.resources
        for section, cpu, mem in (("requests", r.cpu_request, r.memory_request), ("limits", r.cpu_limit, r.memory_limit)):
            vals = {k: v for k, v in (("cpu", cpu), ("memory", mem)) if v}
            if vals:
                res[section] = vals
        if res:
            container["resources"] = res
        mounts, volumes, templates = [], [], []
        for i, st in enumerate(s.storage):
            if st.kind == "omit":
                continue
            vname = _volume_name(st, i)
            mount: dict[str, Any] = {"name": vname, "mountPath": st.mount_path}
            if st.read_only:
                mount["readOnly"] = True
            mounts.append(mount)
            if st.kind == "emptyDir":
                volumes.append({"name": vname, "emptyDir": {"medium": "Memory"} if st.memory_medium else {}})
            elif s.kind == "StatefulSet":
                if all(t.claim_name != st.claim_name for t in templates):
                    templates.append(st)
            else:
                volumes.append({"name": vname, "persistentVolumeClaim": {"claimName": st.claim_name,
                                                                         **({"readOnly": True} if st.read_only else {})}})
                self.claims.setdefault(st.claim_name or vname, st)
                if self.flat and st.source_type == "bind" and st.read_only and st.claim_name:
                    self.code_claims.setdefault(st.claim_name, (st, s.image or ""))
        if mounts:
            container["volumeMounts"] = mounts
        anyuid = s.scc == "anyuid"
        if not anyuid:  # anyuid images start as root and switch user themselves (they need SETUID/SETGID)
            container["securityContext"] = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
        pod: dict[str, Any] = {}
        if anyuid:
            pod["serviceAccountName"] = self.anyuid_account(s)
        elif self.plan.service_account:
            pod["serviceAccountName"] = self.plan.service_account
        if self.plan.image_pull_secret:
            pod["imagePullSecrets"] = [{"name": self.plan.image_pull_secret}]
        if restart_policy:
            pod["restartPolicy"] = restart_policy
        if not anyuid:
            pod["securityContext"] = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
        if s.wait_for:
            inits = []
            for w in s.wait_for:
                init: dict[str, Any] = {"name": k8s.dns_label(f"wait-for-{w.host}"), "image": s.image}
                if self.flat:
                    init["imagePullPolicy"] = "IfNotPresent"
                init["command"] = ["sh", "-c", WAIT_SCRIPT, "wait-for", w.host, str(w.port)]
                if not anyuid:
                    init["securityContext"] = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
                inits.append(init)
            pod["initContainers"] = inits
        pod["containers"] = [container]
        if volumes:
            pod["volumes"] = volumes
        return pod, templates

    def workload(self, s: ServicePlan) -> None:
        labels = _labels(self.plan, s)
        annotations = {f"{ANN}/source-service": s.source_service}
        if s.source_image:
            annotations[f"{ANN}/source-image"] = s.source_image
        template_meta = {"labels": labels}
        if s.kind in ("Deployment", "StatefulSet"):
            pod, templates = self.pod_spec(s, None)
            spec: dict[str, Any] = {"replicas": s.replicas, "selector": {"matchLabels": _selector(self.plan, s)}}
            if s.kind == "StatefulSet":
                spec["serviceName"] = f"{s.name}-headless"
            spec["template"] = {"metadata": template_meta, "spec": pod}
            if s.kind == "Deployment" and any(st.kind == "pvc" and not st.read_only and st.access_mode in (
                    "ReadWriteOnce", "ReadWriteOncePod") for st in s.storage):
                # a RWO volume cannot attach to old and new pod at once; listed before the template, as usual
                spec = {"replicas": spec.pop("replicas"), "strategy": {"type": "Recreate"}, **spec}
            if templates:
                spec["volumeClaimTemplates"] = [self.pvc_template(st) for st in templates]
            doc = {"apiVersion": "apps/v1", "kind": s.kind, "metadata": _meta(s.name, self.plan, labels, annotations),
                   "spec": spec}
        elif s.kind == "Job":
            pod, _ = self.pod_spec(s, "OnFailure")
            doc = {"apiVersion": "batch/v1", "kind": "Job", "metadata": _meta(s.name, self.plan, labels, annotations),
                   "spec": {"backoffLimit": 6, "template": {"metadata": template_meta, "spec": pod}}}
        else:
            pod, _ = self.pod_spec(s, "OnFailure")
            doc = {"apiVersion": "batch/v1", "kind": "CronJob",
                   "metadata": _meta(s.name, self.plan, labels, annotations),
                   "spec": {"schedule": s.schedule, "concurrencyPolicy": "Forbid",
                            "jobTemplate": {"spec": {"template": {"metadata": template_meta, "spec": pod}}}}}
        comment = [f"{s.kind} `{s.name}`" + (f" - source image {s.source_image}" if s.source_image else "")]
        if s.scc == "anyuid":
            comment.append(f"Runs under the anyuid SCC (the image starts as root): oc adm policy add-scc-to-user "
                           f"anyuid -z {self.anyuid_account(s)} -n {self.plan.namespace}")
        if any(st.kind == "pvc" and not st.read_only and st.access_mode == "ReadWriteOnce" for st in s.storage):
            comment.append("Recreate: a ReadWriteOnce volume cannot be attached to the old and the new pod at once.")
        for w in s.wait_for:
            comment.append(f"Init container wait-for-{w.host}: starts the app only once {w.host}:{w.port} accepts "
                           f"connections ({w.evidence}).")
        self.add(f"workloads/{s.name}-{s.kind.lower()}.yaml", doc, comment="\n".join(comment), tier=s.tier)

    def anyuid_account(self, s: ServicePlan) -> str:
        return k8s.dns_label(f"{self.plan.app_name}-{s.name}")

    def pvc_spec(self, st: StoragePlan) -> dict[str, Any]:
        spec: dict[str, Any] = {"accessModes": [st.access_mode], "resources": {"requests": {"storage": st.size}}}
        sc = st.storage_class or self.plan.default_storage_class
        if sc:
            spec["storageClassName"] = sc
        return spec

    def pvc_template(self, st: StoragePlan) -> dict[str, Any]:
        return {"metadata": {"name": st.claim_name}, "spec": self.pvc_spec(st)}

    # ---------------------------------------------------------------- networking
    def networking(self, s: ServicePlan) -> None:
        if s.kind not in ("Deployment", "StatefulSet"):
            return
        labels = _labels(self.plan, s)
        ports = [{"name": p.name, "port": p.port, "targetPort": p.name, "protocol": p.protocol} for p in s.ports]
        if s.kind == "StatefulSet":  # governing Service is required even without ports (stable pod DNS)
            headless: dict[str, Any] = {"clusterIP": "None", "selector": _selector(self.plan, s)}
            if ports:
                headless["ports"] = ports
            self.add(f"networking/{s.name}-headless-service.yaml", {
                "apiVersion": "v1", "kind": "Service", "metadata": _meta(f"{s.name}-headless", self.plan, labels),
                "spec": headless}, tier=s.tier)
        if not ports:
            return
        if s.service_type == "LoadBalancer":
            ip = s.load_balancer_ip or LB_IP_PLACEHOLDER
            annotations = {"metallb.universe.tf/loadBalancerIPs": ip}
            lbs = [x for x in self.plan.services.values() if x.include and x.service_type == "LoadBalancer" and x.ports]
            if len(lbs) > 1:  # several Services on one MetalLB IP (distinct ports) must opt in to sharing it
                annotations["metallb.universe.tf/allow-shared-ip"] = self.plan.app_name
            self.add(f"networking/{s.name}-service.yaml", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": _meta(s.name, self.plan, labels, annotations),
                "spec": {"type": "LoadBalancer", "selector": _selector(self.plan, s), "ports": ports}},
                comment=f"External access through MetalLB (no Route): fixed IP {ip}"
                        + ("  <- replace with a free IP from a MetalLB IPAddressPool" if not s.load_balancer_ip else "")
                        + ". Ports (external -> container): "
                        + ", ".join(f"{p.port} -> {p.target_port}" for p in s.ports) + ".", tier=s.tier)
            if not s.load_balancer_ip:
                self.warn("LB_IP_PLACEHOLDER", s.source_service,
                          f"Service `{s.name}` needs a MetalLB IP: replace {LB_IP_PLACEHOLDER} before applying")
        else:
            self.add(f"networking/{s.name}-service.yaml", {
                "apiVersion": "v1", "kind": "Service", "metadata": _meta(s.name, self.plan, labels),
                "spec": {"type": "ClusterIP", "selector": _selector(self.plan, s), "ports": ports}},
                comment=f"In-cluster name `{s.name}` - the same host name the containers used on Docker.", tier=s.tier)
        if s.route.enabled:
            route: dict[str, Any] = {"to": {"kind": "Service", "name": s.name, "weight": 100},
                                     "port": {"targetPort": s.route.port_name or s.ports[0].name}}
            if s.route.host:
                route["host"] = s.route.host
            if s.route.path:
                route["path"] = s.route.path
            if s.route.tls_termination:
                route["tls"] = {"termination": s.route.tls_termination,
                                "insecureEdgeTerminationPolicy": s.route.insecure_policy}
            else:
                self.warn("ROUTE_NO_TLS", s.source_service, f"Route `{s.name}` is plain HTTP")
            self.add(f"networking/{s.name}-route.yaml", {
                "apiVersion": "route.openshift.io/v1", "kind": "Route", "metadata": _meta(s.name, self.plan, labels),
                "spec": route}, tier=s.tier)

    # --------------------------------------------------- single and steps layouts
    def secret_template(self, app_labels: dict[str, str], file: str) -> dict[str, Any]:
        """The application Secret with placeholder values (never the real ones)."""
        self.warn("SECRET_PLACEHOLDER", None, f"Secret `{self.app_secret}` ({len(self.app_secret_keys)} key(s)) is a "
                  f"placeholder template ({file}); create it in the namespace before deploying")
        return {"apiVersion": "v1", "kind": "Secret",
                "metadata": _meta(self.app_secret, self.plan, app_labels, {
                    f"{ANN}/placeholder": "true",
                    f"{ANN}/provisioning": "replace every placeholder with the real value, apply once; "
                                           "never commit real values to this file"}),
                "type": "Opaque", "stringData": {k: PLACEHOLDER for k in sorted(self.app_secret_keys)}}

    def loader_pod(self, app_labels: dict[str, str]) -> dict[str, Any]:
        """Short-lived pod that mounts every code PVC so `oc rsync` can copy the bind-mounted files onto them."""
        first_image = next(iter(img for _, img in sorted(self.code_claims.values(), key=lambda x: x[0].claim_name or "")
                                if img), "")
        return {"apiVersion": "v1", "kind": "Pod",
                "metadata": _meta("code-loader", self.plan, {**app_labels, "app.kubernetes.io/name": "code-loader"}),
                "spec": {"restartPolicy": "Never",
                         "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                         "containers": [{"name": "loader", "image": first_image, "imagePullPolicy": "IfNotPresent",
                                         "command": ["sleep", "infinity"],
                                         "volumeMounts": [{"name": c, "mountPath": f"/code/{c}"}
                                                          for c in sorted(self.code_claims)],
                                         "securityContext": {"allowPrivilegeEscalation": False,
                                                             "capabilities": {"drop": ["ALL"]}}}],
                         "volumes": [{"name": c, "persistentVolumeClaim": {"claimName": c}}
                                     for c in sorted(self.code_claims)]}}

    def code_users(self, included: list[ServicePlan]) -> dict[str, list[str]]:
        return {c: sorted(s.name for s in included if any(st.claim_name == c for st in s.storage))
                for c in self.code_claims}

    def image_steps(self, included: list[ServicePlan]) -> list[str]:
        """podman commands that copy the existing images to where the cluster pulls them (never rebuilt)."""
        pairs = sorted({(s.source_image, s.image) for s in included if s.image and s.source_image})
        moved = [(src, dst) for src, dst in pairs if src != dst]
        lines: list[str] = []
        if any(dst.startswith(INTERNAL_REGISTRY) for _, dst in moved):
            lines.append("  REG=$(oc get route default-route -n openshift-image-registry -o jsonpath='{.spec.host}')")
            lines.append("  podman login -u $(oc whoami) -p $(oc whoami -t) $REG")
        for src, dst in moved:
            push = "$REG/" + dst[len(INTERNAL_REGISTRY):] if dst.startswith(INTERNAL_REGISTRY) else dst
            lines += [f"  podman load -i <{src.rsplit('/', 1)[-1].replace(':', '_')}.tar>   "
                      f"# or: podman pull {src}  (saved with: docker save {src})",
                      f"  podman tag {src} {push}", f"  podman push {push}"]
        same = [dst for src, dst in pairs if src == dst]
        if same:
            lines.append("  The cluster pulls these images as they are: " + ", ".join(same))
        return lines

    def steps_files(self, included: list[ServicePlan], app_labels: dict[str, str]) -> list[str]:
        """One numbered file per manual step, in deployment order; steps without objects are left out."""
        plan, ns = self.plan, self.plan.namespace

        def pick(category: str, tier: str | None = "any") -> list[tuple[str | None, dict[str, Any]]]:
            return [(c, d) for k, t, c, d in self.step_docs if k == category and (tier == "any" or t == tier)]

        db_work, app_work = pick("workloads", "database"), pick("workloads", "app")
        db_first = bool(db_work)
        shared_sa = pick("security", None)  # plan-wide ServiceAccount: in the first workload file
        db_docs = (shared_sa if db_first else []) + pick("security", "database") + db_work
        app_docs = ([] if db_first else shared_sa) + pick("security", "app") + app_work
        rollout = lambda docs: [f"  oc rollout status {d['kind'].lower()}/{d['metadata']['name']} -n {ns}"  # noqa: E731
                                for _, d in docs if d.get("kind") in ("Deployment", "StatefulSet")]
        anyuid = lambda docs: [f"  oc adm policy add-scc-to-user anyuid -z {d['metadata']['name']} -n {ns}"  # noqa: E731
                               for _, d in docs if d.get("kind") == "ServiceAccount"
                               and (d["metadata"].get("annotations") or {}).get(f"{ANN}/scc") == "anyuid"]
        lbs = [s.name for s in included if s.service_type == "LoadBalancer" and not s.load_balancer_ip and s.ports]

        # (slug, title, objects, extra header lines, applied by the scripts)
        steps: list[tuple[str, str, list[tuple[str | None, dict[str, Any]]], list[str], bool]] = []
        images = self.image_steps(included)
        steps.append(("namespace", "create the namespace and make the images available to the cluster", pick("namespace"),
                      (["Before you start, copy the existing images (they are never rebuilt):"] + images + [""]
                       if images else []) + ["Creating a namespace needs cluster rights. Without them: "
                                             f"oc new-project {ns}   (or ask an administrator) and skip this file."],
                      False))
        steps.append(("pvc", "create the persistent volume claims",
                      pick("storage"), ["Check each size against the data you will copy, plus growth."], True))
        if self.app_secret_keys:
            steps.append(("secret", f"create the application Secret `{self.app_secret}` (once)", [], [], False))
        steps.append(("db", "start the database(s)", db_docs,
                      (["Once, as cluster admin (the image starts as root):"] + anyuid(db_docs)) if anyuid(db_docs)
                      else [], True))
        steps.append(("db-service", "expose the database(s) inside the cluster", pick("networking", "database"),
                      ["Same host names as on Docker, so the application configuration does not change."], True))
        if self.code_claims:
            steps.append(("code-loader", "copy the application code onto its PVC(s), then delete the helper pod",
                          [], [], False))
        steps.append(("deployment", "deploy the application", app_docs,
                      (["Once, as cluster admin (the image starts as root):"] + anyuid(app_docs)) if anyuid(app_docs)
                      else [], True))
        steps.append(("app-service", "expose the application", pick("networking", "app"),
                      [f"Replace {LB_IP_PLACEHOLDER} with a free MetalLB IP first (Service {', '.join(lbs)})."]
                      if lbs else [], True))
        steps = [st for st in steps if st[2] or st[0] in ("secret", "code-loader")]

        total, apply = len(steps), []
        names = [f"{i:02d}-{slug}.yaml" for i, (slug, *_rest) in enumerate(steps, 1)]
        for i, ((slug, title, docs, extra, scripted), name) in enumerate(zip(steps, names), 1):
            header = [f"Step {i} of {total}: {title}",
                      f"{plan.app_name} on OpenShift, namespace {ns}. Generated by the Container Migration Platform; "
                      "review before applying.", ""]
            header += extra + ([""] if extra else [])
            if slug == "secret":
                secret = self.secret_template(app_labels, name)
                header += [f"TEMPLATE: copy this file, replace every {PLACEHOLDER} with the real value, then",
                           f"  oc apply -f <filled-in copy> -n {ns}",
                           f"or: oc create secret generic {self.app_secret} -n {ns} --from-env-file=<file>",
                           f"Keys: {', '.join(sorted(self.app_secret_keys))}. Values were not copied from the source "
                           "host; delete the filled-in copy afterwards."]
                docs = [(None, secret)]
            elif slug == "code-loader":
                users = self.code_users(included)
                deployed = sorted({u for c in users.values() for u in c})
                header += [f"  oc apply -f {name} -n {ns}",
                           f"  oc wait pod/code-loader -n {ns} --for=condition=Ready --timeout=3m"]
                header += [f"  oc rsync {st.source}/ code-loader:/code/{c}/ -n {ns} --strategy=tar"
                           "     # where the Docker host path is readable"
                           for c, (st, _) in sorted(self.code_claims.items())]
                header += [f"  oc delete pod code-loader -n {ns} --wait", "",
                           "Already deployed? The PVCs are ReadWriteOnce: scale "
                           + ", ".join(f"deploy/{u}" for u in deployed) + " to 0 first and back to 1 afterwards.",
                           "The image only needs a `sleep` binary; use any image from the internal registry otherwise."]
                docs = [(None, self.loader_pod(app_labels))]
            else:
                header.append(f"  oc apply -f {name}" + ("" if slug == "namespace" else f" -n {ns}"))
                checks = rollout(docs)
                if checks:
                    header += ["Wait until it is running before the next step:"] + checks
            if i < total:
                header += ["", f"Next: {names[i]}"]
            self.files[f"openshift/{name}"] = _join([("\n".join(header), None)] + docs)
            if scripted:
                apply.append(f"openshift/{name}")
        return apply

    # ------------------------------------------------------------ single layout
    def single_files(self, included: list[ServicePlan], app_labels: dict[str, str]) -> list[str]:
        plan, app = self.plan, self.plan.app_name
        main, secret_file, loader_file = f"{app}.yaml", f"{app}-secret.yaml", f"{app}-code-loader.yaml"
        rank = {"ServiceAccount": 0, "PersistentVolumeClaim": 1}
        docs = sorted(self.docs, key=lambda cd: rank.get(cd[1].get("kind", ""), 2))  # stable: services keep order
        images = sorted({s.image for s in included if s.image})
        anyuid = [self.anyuid_account(s) for s in included if s.scc == "anyuid"]
        lbs = [s.name for s in included if s.service_type == "LoadBalancer" and not s.load_balancer_ip and s.ports]
        steps = [f"oc new-project {plan.namespace}        (or ask an administrator to create the namespace)"]
        internal = [i for i in images if i.startswith(INTERNAL_REGISTRY)]
        if internal:
            steps.append("Push the existing images to the internal registry (podman load / tag / push to "
                         f"$(oc get route default-route -n openshift-image-registry -o jsonpath='{{.spec.host}}')/"
                         f"{plan.namespace}/...). Images are copied, never rebuilt.")
        elif images:
            steps.append("Make these images available to the cluster: " + ", ".join(images))
        if self.app_secret_keys:
            steps.append(f"Create Secret {self.app_secret} ONCE from {secret_file} (fill in the real values), or:\n"
                         f"#       oc create secret generic {self.app_secret} -n {plan.namespace} --from-env-file=<file>\n"
                         f"#     Keys: {', '.join(sorted(self.app_secret_keys))}. This file never contains the values "
                         "and never overwrites the Secret.")
        for sa in anyuid:
            steps.append(f"As cluster admin: oc adm policy add-scc-to-user anyuid -z {sa} -n {plan.namespace}")
        if lbs:
            steps.append(f"Replace {LB_IP_PLACEHOLDER} with a free MetalLB IP (Service {', '.join(lbs)}).")
        steps.append("Check the PVC sizes below against the data you will copy (chosen in the Migrate wizard).")
        steps.append(f"oc apply -f {main}")
        if self.code_claims:
            steps.append(f"Copy the application files onto the code PVC(s): see {loader_file}.")
        header = [f"{app} on OpenShift: {len(included)} service(s) from the running Docker containers.",
                  "Generated by the Container Migration Platform. Review before applying.", "",
                  "Steps (first install):"]
        header += [f"  {i}. {line}" for i, line in enumerate(steps, 1)]
        self.files[f"openshift/{main}"] = _join([("\n".join(header), None)] + docs)
        apply = [f"openshift/{main}"]
        if self.app_secret_keys:
            self.files[f"openshift/{secret_file}"] = _join([(
                f"Secret {self.app_secret}: TEMPLATE. Replace {PLACEHOLDER} with the real values, then\n"
                f"  oc apply -f {secret_file}     (once; later changes: oc patch / oc edit)\n"
                f"Delete the filled-in copy afterwards. Values were not copied from the source host.",
                self.secret_template(app_labels, secret_file))])
        if self.code_claims:
            pod = self.loader_pod(app_labels)
            users = self.code_users(included)
            lines = ["Short-lived helper pod: copies the bind-mounted files from the Docker host onto their PVC(s).",
                     "The PVCs are ReadWriteOnce, so scale the users down first:"]
            for c in sorted(self.code_claims):
                lines.append(f"  oc scale deploy/{' deploy/'.join(users[c])} -n {plan.namespace} --replicas=0")
            lines += [f"  oc apply -f {loader_file}",
                      f"  oc wait pod/code-loader -n {plan.namespace} --for=condition=Ready --timeout=3m"]
            for c, (st, _) in sorted(self.code_claims.items()):
                lines.append(f"  oc rsync {st.source}/ code-loader:/code/{c}/ -n {plan.namespace} --strategy=tar"
                             f"     # from the Docker host path")
            lines.append(f"  oc delete pod code-loader -n {plan.namespace} --wait")
            for c in sorted(self.code_claims):
                lines.append(f"  oc scale deploy/{' deploy/'.join(users[c])} -n {plan.namespace} --replicas=1")
            lines.append("The image only needs a `sleep` binary; use any image from the internal registry otherwise.")
            self.files[f"openshift/{loader_file}"] = _join([("\n".join(lines), pod)])
        return apply

    # ------------------------------------------------------------------- render
    def render(self) -> RenderResult:
        plan = self.plan
        app_labels = {"app.kubernetes.io/part-of": plan.app_name, "app.kubernetes.io/managed-by": MANAGED_BY}
        # Namespace creation needs cluster permissions: rendered for the administrator, not part of `oc apply -k`.
        self.add("namespace/namespace.yaml", {"apiVersion": "v1", "kind": "Namespace",
                                               "metadata": {"name": plan.namespace, "labels": app_labels}},
                 in_kustomization=False)
        if plan.service_account:
            self.add("security/serviceaccount.yaml", {
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": _meta(plan.service_account, plan, app_labels)})
        included = [s for _, s in sorted(plan.services.items()) if s.include]
        for s in included:
            for e in self.env.get(s.source_service, []):
                if e.target == "secret":
                    self.secret_users[e.name] = self.secret_users.get(e.name, 0) + 1
        for s in included:
            if s.scc == "anyuid":
                sa = self.anyuid_account(s)
                self.add(f"security/{sa}-serviceaccount.yaml", {
                    "apiVersion": "v1", "kind": "ServiceAccount",
                    "metadata": _meta(sa, plan, app_labels, {f"{ANN}/scc": "anyuid"})},
                    comment=f"Service account of `{s.name}`. Once, as cluster admin:\n"
                            f"  oc adm policy add-scc-to-user anyuid -z {sa} -n {plan.namespace}", tier=s.tier)
        for s in included:
            self.workload(s)
            self.networking(s)
        for claim, st in sorted(self.claims.items()):
            note = (f"Size {st.size}: check it against the data you will copy, plus growth." if self.flat
                    else f"Size {st.size} is a placeholder: set it from the source volume's usage plus growth.")
            if st.source:
                note = f"From {'bind mount' if st.source_type == 'bind' else 'volume'} `{st.source}`. " + note
            self.add(f"storage/{claim}-pvc.yaml", {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": _meta(claim, plan, app_labels), "spec": self.pvc_spec(st)}, comment=note)
        apply_files: list[str]
        if self.steps:
            apply_files = self.steps_files(included, app_labels)
        elif self.single:
            apply_files = self.single_files(included, app_labels)
        else:
            self.files["openshift/kustomization.yaml"] = _yaml({
                "apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
                "namespace": plan.namespace, "resources": sorted(self.resources)})
            apply_files = ["openshift/kustomization.yaml"]
        meta = {
            **self.metadata,
            "renderer": RENDERER_VERSION,
            "layout": plan.layout,
            "apply": apply_files,
            "namespace": plan.namespace,
            "app_name": plan.app_name,
            "services": {s.source_service: {"name": s.name, "kind": s.kind, "image": s.image,
                                            "source_image": s.source_image} for s in included},
            "excluded_services": sorted(k for k, s in plan.services.items() if not s.include),
            "environment": self.env_summary,  # names and targets only — never values
            "warnings": self.warnings,
        }
        self.files["migration-metadata.json"] = json.dumps(meta, indent=2, sort_keys=True) + "\n"
        h = hashlib.sha256()
        for path in sorted(self.files):
            h.update(path.encode() + b"\0" + self.files[path].encode() + b"\0")
        return RenderResult(files=dict(sorted(self.files.items())), warnings=self.warnings, digest=h.hexdigest())


def render(plan: MigrationPlan, env: dict[str, list[EnvEntry]], metadata: dict[str, Any]) -> RenderResult:
    """Render manifests. `metadata` must be deterministic (no timestamps) to keep the digest stable."""
    return _Renderer(plan, env, metadata).render()

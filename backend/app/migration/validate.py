"""Offline manifest validation (spec §10.5, Phase 3): schema, references, security policy, cluster interface.

Deterministic: the same manifest files always produce the same report (issues sorted, no timestamps).

* Schema: a built-in structural schema (`cmp-schema/1`) for every kind the renderer emits — required
  fields, types, names, ports, quantities. It is NOT the full Kubernetes OpenAPI schema. When
  `CMP_KUBECONFORM_PATH` is configured, kubeconform runs additionally against offline schemas
  (argv only, no shell, timeout). The kubeconform adapter is tested with a simulated runner only.
* References: Service selectors match a workload, Routes target an existing Service port, ConfigMap /
  Secret / PVC / ServiceAccount references resolve inside the set (or are flagged as external).
* Security: the OpenShift `restricted-v2` SCC rules plus package hygiene (no literal Secret values,
  no `latest` tags, unmapped images, missing resources/probes).
* Cluster: server-side dry run needs cluster access through the bastion agent (Phase 5); the report
  says so explicitly instead of pretending the check ran.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import yaml

from . import k8s
from .renderer import ANN, PLACEHOLDER

VALIDATOR_VERSION = "cmp-validator/1"
SCHEMA_VERSION = "cmp-schema/1"
POLICY = "restricted-v2"

KNOWN_KINDS = {
    ("v1", "Namespace"), ("v1", "ConfigMap"), ("v1", "Secret"), ("v1", "Service"), ("v1", "ServiceAccount"),
    ("v1", "PersistentVolumeClaim"), ("apps/v1", "Deployment"), ("apps/v1", "StatefulSet"), ("batch/v1", "Job"),
    ("batch/v1", "CronJob"), ("route.openshift.io/v1", "Route"), ("v1", "Pod"),
}
CLUSTER_SCOPED = {"Namespace"}
WORKLOADS = {"Deployment", "StatefulSet", "Job", "CronJob"}
QUANTITY = re.compile(r"^([+-]?[0-9.]+)([eE][-+]?[0-9]+|[mkMGTPE]i?|Ki|n|u)?$")
CRON_FIELD = re.compile(r"^[\d*/,\-A-Za-z?LW#]+$")
ACCESS_MODES = {"ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"}
PROTOCOLS = {"TCP", "UDP", "SCTP"}
ALLOWED_ADD_CAPS = {"NET_BIND_SERVICE"}

Runner = Callable[[list[str], int], tuple[int, str, str]]


@dataclass
class _Issues:
    items: list[dict[str, Any]] = field(default_factory=list)

    def add(self, severity: str, rule: str, file: str, kind: str | None, name: str | None, message: str,
            field_path: str | None = None) -> None:
        self.items.append({"severity": severity, "rule": rule, "file": file, "kind": kind, "name": name,
                           "field": field_path, "message": message})

    def sorted(self) -> list[dict[str, Any]]:
        order = {"error": 0, "warning": 1, "info": 2}
        return sorted(self.items, key=lambda i: (order[i["severity"]], i["file"], i["rule"], i["field"] or "",
                                                 i["message"]))


@dataclass
class _Res:
    file: str
    doc: dict[str, Any]

    @property
    def kind(self) -> str:
        return str(self.doc.get("kind"))

    @property
    def name(self) -> str | None:
        meta = self.doc.get("metadata")
        return meta.get("name") if isinstance(meta, dict) else None


def _get(d: Any, *path: str) -> Any:
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _pod_spec(r: _Res) -> dict[str, Any] | None:
    spec = r.doc.get("spec")
    if r.kind in ("Deployment", "StatefulSet", "Job"):
        return _get(spec, "template", "spec")
    if r.kind == "CronJob":
        return _get(spec, "jobTemplate", "spec", "template", "spec")
    if r.kind == "Pod":  # helper pods (e.g. the code loader of the single-file and step layouts)
        return spec if isinstance(spec, dict) else None
    return None


def _template_labels(r: _Res) -> dict[str, Any]:
    spec = r.doc.get("spec")
    path = ("jobTemplate", "spec", "template", "metadata", "labels") if r.kind == "CronJob" else (
        "template", "metadata", "labels")
    labels = _get(spec, *path)
    return labels if isinstance(labels, dict) else {}


# ------------------------------------------------------------------------------------------ schema
def _schema(r: _Res, namespace: str, out: _Issues) -> None:
    f, kind, name = r.file, r.kind, r.name
    api = r.doc.get("apiVersion")
    if (api, kind) not in KNOWN_KINDS:
        out.add("error", "SCHEMA_KIND", f, kind, name, f"unsupported apiVersion/kind {api}/{kind}")
        return
    meta = r.doc.get("metadata")
    if not isinstance(meta, dict) or not isinstance(name, str):
        out.add("error", "SCHEMA_METADATA", f, kind, name, "metadata.name is required", "metadata.name")
        return
    label_kinds = {"Namespace", "Service"}
    pattern = k8s.DNS1123_LABEL if kind in label_kinds else k8s.DNS1123_SUBDOMAIN
    if not pattern.match(name) or (kind in label_kinds and len(name) > 63):
        out.add("error", "SCHEMA_NAME", f, kind, name, f"`{name}` is not a valid DNS-1123 name", "metadata.name")
    if kind in CLUSTER_SCOPED:
        if "namespace" in meta:
            out.add("error", "SCHEMA_NAMESPACE", f, kind, name, "cluster-scoped object must not set a namespace")
    elif meta.get("namespace") != namespace:
        out.add("error", "SCHEMA_NAMESPACE", f, kind, name,
                f"metadata.namespace is `{meta.get('namespace')}`, expected `{namespace}`", "metadata.namespace")
    for section in ("labels", "annotations"):
        vals = meta.get(section)
        if vals is not None and (not isinstance(vals, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in vals.items())):
            out.add("error", "SCHEMA_TYPE", f, kind, name, f"metadata.{section} must map strings to strings")
    labels = meta.get("labels") or {}
    for k, v in labels.items() if isinstance(labels, dict) else []:
        if isinstance(v, str) and (len(v) > 63 or not re.fullmatch(r"([A-Za-z0-9]([-_.A-Za-z0-9]*[A-Za-z0-9])?)?", v)):
            out.add("error", "SCHEMA_LABEL", f, kind, name, f"label `{k}` has an invalid value `{v}`")

    spec = r.doc.get("spec")
    if kind in ("Deployment", "StatefulSet"):
        sel = _get(spec, "selector", "matchLabels")
        if not isinstance(sel, dict) or not sel:
            out.add("error", "SCHEMA_REQUIRED", f, kind, name, "spec.selector.matchLabels is required")
        elif any(_template_labels(r).get(k) != v for k, v in sel.items()):
            out.add("error", "SCHEMA_SELECTOR", f, kind, name, "spec.selector does not match the pod template labels")
        reps = _get(spec, "replicas")
        if reps is not None and (not isinstance(reps, int) or isinstance(reps, bool) or reps < 0):
            out.add("error", "SCHEMA_TYPE", f, kind, name, "spec.replicas must be a non-negative integer")
        if kind == "StatefulSet" and not _get(spec, "serviceName"):
            out.add("error", "SCHEMA_REQUIRED", f, kind, name, "spec.serviceName is required for a StatefulSet")
    if kind == "CronJob":
        sched = _get(spec, "schedule")
        parts = sched.split() if isinstance(sched, str) else []
        if not (isinstance(sched, str) and (sched.startswith("@") or (
                len(parts) == 5 and all(CRON_FIELD.match(p) for p in parts)))):
            out.add("error", "SCHEMA_CRON", f, kind, name, f"spec.schedule `{sched}` is not a valid cron expression")
    if kind in WORKLOADS or kind == "Pod":
        pod = _pod_spec(r)
        if not isinstance(pod, dict):
            out.add("error", "SCHEMA_REQUIRED", f, kind, name, "pod template spec is required")
        else:
            _pod_schema(r, pod, out)
    if kind == "Service":
        ports = _get(spec, "ports")
        if _get(spec, "clusterIP") == "None" and ports is None:
            pass  # headless governing Service without ports is valid
        elif not isinstance(ports, list) or not ports:
            out.add("error", "SCHEMA_REQUIRED", f, kind, name, "spec.ports must not be empty")
        else:
            names = [p.get("name") for p in ports if isinstance(p, dict)]
            if len(ports) > 1 and (None in names or len(set(names)) != len(names)):
                out.add("error", "SCHEMA_PORT", f, kind, name, "multiple ports need unique names")
            for p in ports:
                if not isinstance(p, dict) or not _valid_port(p.get("port")):
                    out.add("error", "SCHEMA_PORT", f, kind, name, f"invalid service port {p!r}")
                elif p.get("protocol", "TCP") not in PROTOCOLS:
                    out.add("error", "SCHEMA_PORT", f, kind, name, f"invalid protocol {p.get('protocol')}")
    if kind == "PersistentVolumeClaim":
        _pvc_schema(f, kind, name, spec, out)
    if kind in ("ConfigMap", "Secret"):
        for section in ("data", "stringData"):
            data = r.doc.get(section)
            if data is None:
                continue
            if not isinstance(data, dict):
                out.add("error", "SCHEMA_TYPE", f, kind, name, f"{section} must be a mapping")
                continue
            for key, val in data.items():
                if not isinstance(key, str) or not k8s.ENV_KEY.match(key):
                    out.add("error", "SCHEMA_KEY", f, kind, name, f"`{key}` is not a valid {kind} key")
                if not isinstance(val, str):
                    out.add("error", "SCHEMA_TYPE", f, kind, name, f"{section}.{key} must be a string")
    if kind == "Route":
        to = _get(spec, "to")
        if not isinstance(to, dict) or to.get("kind") != "Service" or not to.get("name"):
            out.add("error", "SCHEMA_REQUIRED", f, kind, name, "spec.to must reference a Service by name")
        tls = _get(spec, "tls")
        if tls is not None:
            if _get(tls, "termination") not in ("edge", "passthrough", "reencrypt"):
                out.add("error", "SCHEMA_ROUTE", f, kind, name, "spec.tls.termination must be edge|passthrough|reencrypt")
            pol = _get(tls, "insecureEdgeTerminationPolicy")
            if pol not in (None, "None", "Allow", "Redirect"):
                out.add("error", "SCHEMA_ROUTE", f, kind, name, f"invalid insecureEdgeTerminationPolicy `{pol}`")


def _valid_port(p: Any) -> bool:
    return isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535


def _pvc_schema(f: str, kind: str, name: str | None, spec: Any, out: _Issues) -> None:
    modes = _get(spec, "accessModes")
    if not isinstance(modes, list) or not modes or any(m not in ACCESS_MODES for m in modes):
        out.add("error", "SCHEMA_PVC", f, kind, name, f"invalid accessModes {modes!r}")
    size = _get(spec, "resources", "requests", "storage")
    if not isinstance(size, str) or not QUANTITY.match(size):
        out.add("error", "SCHEMA_QUANTITY", f, kind, name, f"invalid storage request {size!r}")


def _pod_schema(r: _Res, pod: dict[str, Any], out: _Issues) -> None:
    f, kind, name = r.file, r.kind, r.name
    containers = pod.get("containers")
    if not isinstance(containers, list) or not containers:
        out.add("error", "SCHEMA_REQUIRED", f, kind, name, "at least one container is required")
        return
    if kind in ("Job", "CronJob") and pod.get("restartPolicy") not in ("OnFailure", "Never"):
        out.add("error", "SCHEMA_RESTART", f, kind, name, "Job pods need restartPolicy OnFailure or Never")
    volumes = {v.get("name") for v in pod.get("volumes") or [] if isinstance(v, dict)}
    if kind == "StatefulSet":
        volumes |= {_get(t, "metadata", "name") for t in _get(r.doc, "spec", "volumeClaimTemplates") or []}
        for t in _get(r.doc, "spec", "volumeClaimTemplates") or []:
            _pvc_schema(f, kind, name, _get(t, "spec"), out)
    inits = pod.get("initContainers") or []
    if not isinstance(inits, list):
        out.add("error", "SCHEMA_REQUIRED", f, kind, name, "initContainers must be a list")
        inits = []
    for c in inits:
        cname = c.get("name") if isinstance(c, dict) else None
        if not isinstance(cname, str) or not k8s.DNS1123_LABEL.match(cname):
            out.add("error", "SCHEMA_NAME", f, kind, name, f"invalid init container name {cname!r}")
            continue
        image = c.get("image")
        if not isinstance(image, str) or not image.strip() or any(ch.isspace() for ch in image):
            out.add("error", "SCHEMA_IMAGE", f, kind, name, f"init container `{cname}` has an invalid image {image!r}")
        for m in c.get("volumeMounts") or []:
            if _get(m, "name") not in volumes:
                out.add("error", "SCHEMA_VOLUME", f, kind, name,
                        f"init container `{cname}`: volumeMount `{_get(m, 'name')}` has no matching volume")
    names = [c.get("name") for c in [*containers, *inits] if isinstance(c, dict)]
    if len(names) != len(set(names)):
        out.add("error", "SCHEMA_NAME", f, kind, name, "container names must be unique (including init containers)")
    for c in containers:
        cname = c.get("name") if isinstance(c, dict) else None
        if not isinstance(cname, str) or not k8s.DNS1123_LABEL.match(cname):
            out.add("error", "SCHEMA_NAME", f, kind, name, f"invalid container name {cname!r}")
            continue
        image = c.get("image")
        if not isinstance(image, str) or not image.strip() or any(ch.isspace() for ch in image):
            out.add("error", "SCHEMA_IMAGE", f, kind, name, f"container `{cname}` has an invalid image {image!r}")
        elif "${" in image or "$(" in image:
            out.add("error", "SCHEMA_IMAGE", f, kind, name, f"container `{cname}` image contains unresolved "
                    f"interpolation `{image}`")
        pnames = []
        for p in c.get("ports") or []:
            if not _valid_port(_get(p, "containerPort")):
                out.add("error", "SCHEMA_PORT", f, kind, name, f"container `{cname}`: invalid containerPort {p!r}")
            pn = _get(p, "name")
            if pn is not None:
                pnames.append(pn)
                if not isinstance(pn, str) or not k8s.PORT_NAME.match(pn) or not re.search("[a-z]", pn):
                    out.add("error", "SCHEMA_PORT", f, kind, name,
                            f"container `{cname}`: port name `{pn}` must be an IANA service name (max 15)")
            if _get(p, "protocol") not in (None, *PROTOCOLS):
                out.add("error", "SCHEMA_PORT", f, kind, name, f"container `{cname}`: invalid protocol")
        if len(pnames) != len(set(pnames)):
            out.add("error", "SCHEMA_PORT", f, kind, name, f"container `{cname}`: duplicate port names")
        for e in c.get("env") or []:
            ename = _get(e, "name")
            if not isinstance(ename, str) or not ename:
                out.add("error", "SCHEMA_ENV", f, kind, name, f"container `{cname}`: env entry without a name")
            elif "value" in e and "valueFrom" in e:
                out.add("error", "SCHEMA_ENV", f, kind, name, f"env `{ename}` sets both value and valueFrom")
        for section in ("requests", "limits"):
            for res, q in (_get(c, "resources", section) or {}).items():
                if not isinstance(q, str) or not QUANTITY.match(q):
                    out.add("error", "SCHEMA_QUANTITY", f, kind, name,
                            f"container `{cname}`: invalid {section}.{res} {q!r}")
        for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
            pr = c.get(probe)
            if pr is not None:
                handlers = [h for h in ("exec", "httpGet", "tcpSocket", "grpc") if h in pr]
                if len(handlers) != 1:
                    out.add("error", "SCHEMA_PROBE", f, kind, name,
                            f"container `{cname}`: {probe} needs exactly one handler")
        for m in c.get("volumeMounts") or []:
            if _get(m, "name") not in volumes:
                out.add("error", "SCHEMA_VOLUME", f, kind, name,
                        f"container `{cname}`: volumeMount `{_get(m, 'name')}` has no matching volume")
            mp = _get(m, "mountPath")
            if not isinstance(mp, str) or not mp.startswith("/"):
                out.add("error", "SCHEMA_VOLUME", f, kind, name, f"container `{cname}`: mountPath must be absolute")


# -------------------------------------------------------------------------------------- references
def _references(resources: list[_Res], kustomization: dict[str, Any] | None, files: dict[str, str],
                out: _Issues, *, single: bool = False) -> None:
    by_kind: dict[str, dict[str, _Res]] = {}
    for r in resources:
        if r.name:
            by_kind.setdefault(r.kind, {})[r.name] = r
    workloads = [r for r in resources if r.kind in WORKLOADS]
    services = by_kind.get("Service", {})
    for r in services.values():
        sel = _get(r.doc, "spec", "selector") or {}
        targets = [w for w in workloads if sel and all(_template_labels(w).get(k) == v for k, v in sel.items())]
        if not targets:
            out.add("error", "REF_SERVICE_SELECTOR", r.file, r.kind, r.name, "selector matches no workload in the set")
        for p in _get(r.doc, "spec", "ports") or []:
            tp = _get(p, "targetPort")
            if isinstance(tp, str) and targets and not any(
                    tp == _get(cp, "name") for w in targets for c in (_pod_spec(w) or {}).get("containers") or []
                    for cp in c.get("ports") or []):
                out.add("error", "REF_TARGET_PORT", r.file, r.kind, r.name, f"targetPort `{tp}` is not a named "
                        "container port of the selected workload")
    for r in by_kind.get("Route", {}).values():
        svc_name = _get(r.doc, "spec", "to", "name")
        svc = services.get(svc_name)
        if svc is None:
            out.add("error", "REF_ROUTE_SERVICE", r.file, r.kind, r.name, f"Service `{svc_name}` is not in the set")
            continue
        tp = _get(r.doc, "spec", "port", "targetPort")
        if tp is not None and not any(tp in (_get(p, "name"), _get(p, "port"), _get(p, "targetPort"))
                                      for p in _get(svc.doc, "spec", "ports") or []):
            out.add("error", "REF_ROUTE_PORT", r.file, r.kind, r.name, f"port `{tp}` is not a port of `{svc_name}`")
    for w in workloads:
        pod = _pod_spec(w) or {}
        sa = pod.get("serviceAccountName")
        if sa and sa not in by_kind.get("ServiceAccount", {}):
            out.add("warning", "REF_SERVICE_ACCOUNT", w.file, w.kind, w.name,
                    f"ServiceAccount `{sa}` is not in the set; it must exist in the namespace")
        if w.kind == "StatefulSet":
            sn = _get(w.doc, "spec", "serviceName")
            if sn and sn not in services:
                out.add("error", "REF_HEADLESS_SERVICE", w.file, w.kind, w.name, f"governing Service `{sn}` is missing")
        for v in pod.get("volumes") or []:
            claim = _get(v, "persistentVolumeClaim", "claimName")
            if claim and claim not in by_kind.get("PersistentVolumeClaim", {}):
                out.add("error", "REF_PVC", w.file, w.kind, w.name, f"PersistentVolumeClaim `{claim}` is not in the set")
        for c in pod.get("containers") or []:
            for ef in c.get("envFrom") or []:
                for key, kind in (("configMapRef", "ConfigMap"), ("secretRef", "Secret")):
                    ref = _get(ef, key, "name")
                    if ref and ref not in by_kind.get(kind, {}):
                        out.add("error", "REF_ENV_FROM", w.file, w.kind, w.name, f"{kind} `{ref}` is not in the set")
            for e in c.get("env") or []:
                for key, kind in (("secretKeyRef", "Secret"), ("configMapKeyRef", "ConfigMap")):
                    ref = _get(e, "valueFrom", key, "name")
                    if ref and ref not in by_kind.get(kind, {}):
                        out.add("info", "REF_EXTERNAL", w.file, w.kind, w.name,
                                f"`{_get(e, 'name')}` reads existing {kind} `{ref}`; it must exist in the namespace")
    if single:  # `oc apply -f` of multi-document files; the Secret template and loader pod are applied separately
        return
    if kustomization is None:
        out.add("error", "KUSTOMIZE_MISSING", "openshift/kustomization.yaml", None, None, "kustomization.yaml missing")
        return
    listed = kustomization.get("resources") or []
    for res in listed:
        if f"openshift/{res}" not in files:
            out.add("error", "KUSTOMIZE_RESOURCE", "openshift/kustomization.yaml", "Kustomization", None,
                    f"resource `{res}` does not exist")
    for r in resources:
        rel = r.file.removeprefix("openshift/")
        if rel in listed:
            if _is_placeholder_secret(r):
                out.add("error", "KUSTOMIZE_PLACEHOLDER_SECRET", r.file, r.kind, r.name,
                        "a placeholder Secret is part of the kustomization; `oc apply -k` would overwrite the real "
                        "Secret with placeholders")
        elif r.kind not in ("Namespace",) and not _is_placeholder_secret(r):
            out.add("warning", "KUSTOMIZE_UNLISTED", r.file, r.kind, r.name, "not listed in kustomization.yaml")


def _is_placeholder_secret(r: _Res) -> bool:
    return r.kind == "Secret" and _get(r.doc, "metadata", "annotations", f"{ANN}/placeholder") == "true"


# ---------------------------------------------------------------------------------------- security
def _security(r: _Res, out: _Issues, anyuid: set[str] | None = None) -> None:
    f, kind, name = r.file, r.kind, r.name
    if kind == "Secret":
        for section in ("data", "stringData"):
            for key, val in (r.doc.get(section) or {}).items():
                if val != PLACEHOLDER:
                    out.add("error", "SEC_LITERAL_SECRET", f, kind, name,
                            f"`{key}` holds a literal value; packages must contain placeholders only")
        if _is_placeholder_secret(r):
            keys = sorted((r.doc.get("stringData") or {}).keys())
            out.add("info", "SEC_PROVISION_SECRET", f, kind, name,
                    f"provision Secret `{name}` ({', '.join(keys)}) in the namespace before deploying")
    if kind == "Route":
        tls = _get(r.doc, "spec", "tls")
        if not tls:
            out.add("warning", "SEC_ROUTE_PLAIN_HTTP", f, kind, name, "Route is exposed without TLS")
        elif _get(tls, "insecureEdgeTerminationPolicy") == "Allow":
            out.add("warning", "SEC_ROUTE_INSECURE", f, kind, name, "Route allows plain HTTP alongside TLS")
    if kind == "Service" and _get(r.doc, "spec", "type") in ("NodePort", "LoadBalancer"):
        out.add("warning", "SEC_SERVICE_EXPOSURE", f, kind, name, f"Service type {_get(r.doc, 'spec', 'type')} "
                "exposes the workload outside the cluster")
    if kind not in WORKLOADS and kind != "Pod":
        return
    pod = _pod_spec(r) or {}
    sa = pod.get("serviceAccountName")
    if sa and sa in (anyuid or set()):
        # Documented exception: the image must start as root; an administrator grants the SCC explicitly.
        out.add("warning", "SEC_ANYUID", f, kind, name, f"runs under the anyuid SCC through ServiceAccount `{sa}`, "
                f"not {POLICY}; an administrator must grant it (oc adm policy add-scc-to-user anyuid -z {sa})")
        relaxed = {"SEC_RUN_AS_NON_ROOT", "SEC_PRIVILEGE_ESCALATION", "SEC_CAPABILITIES_DROP", "SEC_SECCOMP"}
        inner = _Issues()
        _security_pod(r, pod, inner)
        out.items.extend(i for i in inner.items if i["rule"] not in relaxed)
        return
    _security_pod(r, pod, out)


def _security_pod(r: _Res, pod: dict[str, Any], out: _Issues) -> None:
    f, kind, name = r.file, r.kind, r.name
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if pod.get(flag):
            out.add("error", "SEC_HOST_NAMESPACE", f, kind, name, f"{flag} is not allowed by {POLICY}")
    for v in pod.get("volumes") or []:
        if "hostPath" in v:
            out.add("error", "SEC_HOST_PATH", f, kind, name, f"hostPath volume `{v.get('name')}` is not allowed")
    psc = pod.get("securityContext") or {}
    if psc.get("runAsUser") == 0:
        out.add("error", "SEC_RUN_AS_ROOT", f, kind, name, "pod runs as UID 0")
    source_image = _get(r.doc, "metadata", "annotations", f"{ANN}/source-image")
    every = [(c, False) for c in pod.get("containers") or []] + [(c, True) for c in pod.get("initContainers") or []]
    for c, is_init in every:
        cname = c.get("name")
        csc = c.get("securityContext") or {}
        if csc.get("privileged"):
            out.add("error", "SEC_PRIVILEGED", f, kind, name, f"container `{cname}` is privileged")
        if csc.get("allowPrivilegeEscalation") is not False:
            out.add("error", "SEC_PRIVILEGE_ESCALATION", f, kind, name,
                    f"container `{cname}` must set allowPrivilegeEscalation: false")
        drop = _get(csc, "capabilities", "drop") or []
        if "ALL" not in drop:
            out.add("error", "SEC_CAPABILITIES_DROP", f, kind, name, f"container `{cname}` must drop ALL capabilities")
        added = set(_get(csc, "capabilities", "add") or []) - ALLOWED_ADD_CAPS
        if added:
            out.add("error", "SEC_CAPABILITIES_ADD", f, kind, name,
                    f"container `{cname}` adds {', '.join(sorted(added))}; only NET_BIND_SERVICE is allowed")
        non_root = csc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        if non_root is not True:
            out.add("error", "SEC_RUN_AS_NON_ROOT", f, kind, name, f"container `{cname}` must run as non-root")
        uid = csc.get("runAsUser", psc.get("runAsUser"))
        if uid == 0:
            out.add("error", "SEC_RUN_AS_ROOT", f, kind, name, f"container `{cname}` runs as UID 0")
        elif uid is not None:
            out.add("warning", "SEC_FIXED_UID", f, kind, name, f"container `{cname}` pins UID {uid}; {POLICY} "
                    "assigns a UID from the namespace range and rejects others")
        seccomp = _get(csc, "seccompProfile", "type") or _get(psc, "seccompProfile", "type")
        if seccomp not in ("RuntimeDefault", "Localhost"):
            out.add("warning", "SEC_SECCOMP", f, kind, name, f"container `{cname}` has no RuntimeDefault seccomp profile")
        for p in c.get("ports") or []:
            if p.get("hostPort"):
                out.add("error", "SEC_HOST_PORT", f, kind, name, f"container `{cname}` uses hostPort {p['hostPort']}")
        if is_init:  # image / resource / probe advice is given once, for the main container
            continue
        image = c.get("image") or ""
        last = image.rsplit("/", 1)[-1]
        if "@sha256:" not in image and (":" not in last or last.endswith(":latest")):
            out.add("warning", "SEC_IMAGE_TAG", f, kind, name, f"image `{image}` uses `latest` or no tag; pin a "
                    "version or digest for a reproducible deployment")
        if source_image and image == source_image:
            out.add("warning", "SEC_IMAGE_UNMAPPED", f, kind, name, f"image `{image}` still points at the source "
                    "registry; add a registry mapping to the target registry")
        res = c.get("resources") or {}
        if not res.get("limits") or "memory" not in (res.get("limits") or {}):
            out.add("warning", "SEC_NO_MEMORY_LIMIT", f, kind, name, f"container `{cname}` has no memory limit")
        if not res.get("requests"):
            out.add("warning", "SEC_NO_REQUESTS", f, kind, name, f"container `{cname}` has no resource requests")
        if kind in ("Deployment", "StatefulSet") and c.get("ports") and not c.get("readinessProbe"):
            out.add("info", "SEC_NO_READINESS", f, kind, name,
                    f"container `{cname}` serves ports without a readiness probe (none was evidenced in the source)")


# --------------------------------------------------------------------------------------- kubeconform
def _default_runner(argv: list[str], timeout: int) -> tuple[int, str, str]:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, shell=False)
    return proc.returncode, proc.stdout[:2_000_000], proc.stderr[:20_000]


def run_kubeconform(files: dict[str, str], *, executable: str, schema_location: str | None,
                    kubernetes_version: str | None, runner: Runner | None = None, timeout: int = 120) -> dict[str, Any]:
    """Run kubeconform over the openshift/ files (offline schemas). Returns {status, issues, summary}."""
    run = runner or _default_runner
    with tempfile.TemporaryDirectory(prefix="cmp-kubeconform-") as tmp:
        paths = []
        for path, text in sorted(files.items()):
            if not path.startswith("openshift/") or not path.endswith(".yaml") or path.endswith("kustomization.yaml"):
                continue
            dest = os.path.join(tmp, *path.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(text)
            paths.append(dest)
        argv = [executable, "-strict", "-summary", "-output", "json"]
        if schema_location:
            argv += ["-schema-location", schema_location]
        if kubernetes_version:
            argv += ["-kubernetes-version", kubernetes_version]
        argv += paths
        try:
            code, stdout, stderr = run(argv, timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "error", "message": f"kubeconform could not run: {type(exc).__name__}", "issues": []}
        try:
            data = json.loads(stdout or "{}")
        except json.JSONDecodeError:
            return {"status": "error", "message": f"unreadable kubeconform output (exit {code}): {stderr[:300]}",
                    "issues": []}
        issues = []
        for res in data.get("resources") or []:
            status = res.get("status")
            if status in ("statusInvalid", "statusError"):
                rel = os.path.relpath(res.get("filename", ""), tmp).replace(os.sep, "/")
                issues.append({"severity": "error", "rule": "KUBECONFORM", "file": rel, "kind": res.get("kind"),
                               "name": res.get("name"), "field": None, "message": str(res.get("msg", ""))[:1000]})
        return {"status": "ok" if code == 0 and not issues else "failed", "summary": data.get("summary"),
                "issues": issues}


# --------------------------------------------------------------------------------------------- main
def validate_manifests(files: dict[str, str], *, namespace: str, kubeconform: dict[str, Any] | None = None,
                       runner: Runner | None = None) -> dict[str, Any]:
    schema, refs, security = _Issues(), _Issues(), _Issues()
    resources: list[_Res] = []
    kustomization: dict[str, Any] | None = None
    try:
        single = json.loads(files.get("migration-metadata.json") or "{}").get("layout") in ("single", "steps")
    except ValueError:
        single = False
    for path, text in sorted(files.items()):
        if not path.endswith(".yaml"):
            continue
        try:
            docs = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError as exc:
            schema.add("error", "SCHEMA_YAML", path, None, None, f"YAML does not parse: {str(exc)[:300]}")
            continue
        if not docs or not all(isinstance(d, dict) for d in docs) or (len(docs) != 1 and not single):
            schema.add("error", "SCHEMA_YAML", path, None, None,
                       "each file must contain exactly one object" if not single else "every document must be an object")
            continue
        if path == "openshift/kustomization.yaml":
            kustomization = docs[0]
            continue
        for d in docs:
            r = _Res(path, d)
            resources.append(r)
            _schema(r, namespace, schema)
    anyuid = {r.name for r in resources if r.kind == "ServiceAccount" and r.name
              and _get(r.doc, "metadata", "annotations", f"{ANN}/scc") == "anyuid"}
    for r in resources:
        _security(r, security, anyuid)
    _references(resources, kustomization, files, refs, single=single)

    engines = [SCHEMA_VERSION]
    kc_report: dict[str, Any] | None = None
    if kubeconform and kubeconform.get("executable"):
        kc_report = run_kubeconform(files, executable=kubeconform["executable"],
                                    schema_location=kubeconform.get("schema_location"),
                                    kubernetes_version=kubeconform.get("kubernetes_version"), runner=runner)
        engines.append("kubeconform")
        for i in kc_report["issues"]:
            schema.items.append(i)
        if kc_report["status"] == "error":
            schema.add("error", "KUBECONFORM_UNAVAILABLE", "-", None, None, kc_report["message"])

    sections = {
        "schema": {"engines": engines, "issues": schema.sorted() + refs.sorted(),
                   "kubeconform": None if kc_report is None else {"status": kc_report["status"],
                                                                  "summary": kc_report.get("summary")}},
        "security": {"policy": POLICY, "issues": security.sorted()},
    }
    every = sections["schema"]["issues"] + sections["security"]["issues"]
    counts = {s: sum(1 for i in every if i["severity"] == s) for s in ("error", "warning", "info")}
    return {
        "validator": VALIDATOR_VERSION,
        "passed": counts["error"] == 0,
        "summary": {"errors": counts["error"], "warnings": counts["warning"], "info": counts["info"],
                    "resources": len(resources)},
        **sections,
        "cluster": {"status": "not_configured",
                    "message": "server-side dry run (`oc apply --dry-run=server`) needs cluster access through the "
                               "bastion agent (Phase 5); run scripts/03-validate.sh from the package meanwhile"},
        "resources": [{"file": r.file, "kind": r.kind, "name": r.name} for r in resources],
    }

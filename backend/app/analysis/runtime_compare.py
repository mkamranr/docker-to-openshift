"""Declared (Compose) versus observed (docker inspect) configuration (spec §5.8).

Neither side is assumed authoritative; the engineer selects a baseline per
service. Sensitive values are compared only by keyed fingerprint and are
always returned masked.
"""

from __future__ import annotations

from typing import Any

from app.adm import schema as adm
from app.core.redaction import MASK, fingerprint

# Variables that container runtimes / base images typically inject.
IMAGE_DEFAULT_ENV = {"PATH", "HOME", "HOSTNAME", "LANG", "LC_ALL", "TERM", "GPG_KEY", "PYTHON_VERSION",
                     "PYTHON_SHA256", "PYTHON_PIP_VERSION", "NODE_VERSION", "YARN_VERSION", "JAVA_HOME",
                     "JAVA_VERSION", "PGDATA", "PG_MAJOR", "PG_VERSION", "NGINX_VERSION", "NJS_VERSION",
                     "PKG_RELEASE", "REDIS_VERSION", "GOSU_VERSION", "container"}

MATCH, DIFFERS, DECLARED_ONLY, RUNTIME_ONLY, UNKNOWN = "match", "differs", "declared_only", "runtime_only", "unknown"


def _diff(attribute: str, declared: Any, observed: Any, status: str, note: str | None = None,
          sensitive: bool = False) -> dict[str, Any]:
    return {"attribute": attribute, "declared": declared, "observed": observed, "status": status,
            "sensitive": sensitive, "note": note}


def _as_list(v: Any) -> list[str] | None:
    if v is None:
        return None
    if isinstance(v, list):
        return [str(x) for x in v]
    return str(v).split()


def _cmp(attribute: str, declared: Any, observed: Any, *, declared_absent_note: str | None = None) -> dict[str, Any]:
    if declared is None and observed in (None, [], ""):
        return _diff(attribute, None, None, MATCH)
    if declared is None:
        return _diff(attribute, None, observed, RUNTIME_ONLY, declared_absent_note)
    if observed in (None, [], ""):
        return _diff(attribute, declared, None, DECLARED_ONLY)
    return _diff(attribute, declared, observed, MATCH if declared == observed else DIFFERS)


def _env(service: adm.Service, container: dict[str, Any], fp_key: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    runtime: dict[str, dict[str, Any]] = container.get("env") or {}
    for name in sorted(set(service.environment) | set(runtime)):
        var = service.environment.get(name)
        rt = runtime.get(name)
        d = var.definitions[var.effective_index] if var and var.effective_index is not None else None
        attr = f"environment.{name}"
        if var is None:
            sensitive = bool(rt and rt.get("is_sensitive"))
            note = "likely an image default" if name in IMAGE_DEFAULT_ENV else "not declared in the selected Compose files"
            out.append(_diff(attr, None, MASK if sensitive else (rt or {}).get("value"), RUNTIME_ONLY, note, sensitive))
            continue
        if rt is None:
            out.append(_diff(attr, MASK if var.is_sensitive else (d.resolved_value if d else None), None,
                             DECLARED_ONLY, None if d else "declared but unresolved", var.is_sensitive))
            continue
        if d is None:
            out.append(_diff(attr, None, MASK if rt.get("is_sensitive") else rt.get("value"), UNKNOWN,
                             "declared value is unresolved; cannot compare", bool(rt.get("is_sensitive"))))
            continue
        sensitive = var.is_sensitive or bool(rt.get("is_sensitive"))
        if sensitive:
            dfp = d.fingerprint or (fingerprint(d.resolved_value, fp_key) if d.resolved_value is not None else None)
            rfp = rt.get("fingerprint") or (fingerprint(rt["value"], fp_key) if rt.get("value") is not None else None)
            status = UNKNOWN if not (dfp and rfp) else (MATCH if dfp == rfp else DIFFERS)
            out.append(_diff(attr, MASK, MASK, status, "compared by fingerprint", True))
        else:
            dv, rv = d.resolved_value, rt.get("value")
            out.append(_diff(attr, dv, rv, MATCH if dv == rv else DIFFERS))
    return out


def _norm_networks(names: list[str], project: str | None) -> list[str]:
    prefix = f"{project}_" if project else ""
    return sorted({n[len(prefix):] if prefix and n.startswith(prefix) else n for n in names})


def _port_key(p: dict[str, Any] | adm.PortMapping) -> str:
    if isinstance(p, adm.PortMapping):
        p = p.model_dump()
    pub = p.get("published")
    return f"{pub + ':' if pub else ''}{p.get('target')}/{p.get('protocol') or 'tcp'}"


def _mount_key(m: dict[str, Any] | adm.VolumeMount) -> str:
    if isinstance(m, adm.VolumeMount):
        m = m.model_dump()
    return str(m.get("target"))


def compare_service(service: adm.Service, container: dict[str, Any], *, project: str | None,
                    fp_key: bytes) -> list[dict[str, Any]]:
    image = container.get("image") or {}
    diffs = [
        _cmp("image", service.image.declared_reference, container.get("image_reference")),
        _cmp("command", _as_list(service.command), container.get("command"),
             declared_absent_note="not declared; image default CMD"),
        _cmp("entrypoint", _as_list(service.entrypoint), container.get("entrypoint"),
             declared_absent_note="not declared; image default ENTRYPOINT"),
        _cmp("user", service.security.user, container.get("user") or None,
             declared_absent_note="not declared; set by the image"),
        _cmp("working_dir", service.working_dir, container.get("working_dir"),
             declared_absent_note="not declared; set by the image"),
        _cmp("restart", service.restart, container.get("restart_policy")
             if container.get("restart_policy") not in (None, "no") else None),
        _cmp("privileged", service.security.privileged or None, container.get("privileged") or None),
        _cmp("cap_add", sorted(service.security.cap_add) or None, sorted(container.get("cap_add") or []) or None),
        _cmp("network_mode", service.security.network_mode, container.get("network_mode")
             if container.get("network_mode") not in (None, "default", "bridge")
             and not str(container.get("network_mode")).endswith("_default") else None),
        _cmp("healthcheck", bool(service.healthcheck and not service.healthcheck.disabled) or None,
             bool(container.get("healthcheck")) or None, declared_absent_note="health check comes from the image"),
    ]
    if image.get("repo_digests"):
        diffs.append(_diff("image.digest", None, image["repo_digests"], RUNTIME_ONLY,
                           "observed digest; pin the migrated image to it"))
    dports, rports = sorted(_port_key(p) for p in service.ports), sorted(_port_key(p) for p in container.get("ports") or [])
    diffs.append(_cmp("ports", dports or None, rports or None))
    dm = {_mount_key(v): f"{v.type}:{v.source or ''}" for v in service.volumes}
    rm = {_mount_key(m): f"{m.get('type')}:{m.get('source') or ''}" for m in container.get("mounts") or []}
    for target in sorted(set(dm) | set(rm)):
        if target in dm and target in rm:
            # Named volumes appear project-prefixed at runtime (demo_db-data).
            d_type, _, d_src = dm[target].partition(":")
            r_type, _, r_src = rm[target].partition(":")
            same = d_type == r_type and (d_src == r_src or (project and r_src == f"{project}_{d_src}") or d_type == "anonymous")
            diffs.append(_diff(f"mounts.{target}", dm[target], rm[target], MATCH if same else DIFFERS))
        else:
            diffs.append(_cmp(f"mounts.{target}", dm.get(target), rm.get(target)))
    dnets = sorted(service.networks) or (["default"] if not service.security.network_mode else [])
    rnets = _norm_networks(list((container.get("networks") or {}).keys()), project)
    diffs.append(_cmp("networks", dnets or None, rnets or None))
    if service.resources.memory_limit or container.get("memory_limit"):
        diffs.append(_cmp("memory_limit", service.resources.memory_limit, container.get("memory_limit"),
                          declared_absent_note="runtime limit set outside the selected Compose files"))
    diffs.extend(_env(service, container, fp_key))
    return diffs


def compare_model(model: adm.ApplicationModel, containers_by_service: dict[str, list[dict[str, Any]]], *,
                  fp_key: bytes, baselines: dict[str, Any]) -> dict[str, Any]:
    project = model.invocation.project_name if model.invocation else None
    services = []
    for name in sorted(model.services):
        svc = model.services[name]
        rows = []
        for c in containers_by_service.get(name, []):
            diffs = compare_service(svc, c, project=project, fp_key=fp_key)
            counts: dict[str, int] = {}
            for d in diffs:
                counts[d["status"]] = counts.get(d["status"], 0) + 1
            rows.append({"container": c.get("name"), "state": c.get("state"), "source_host": c.get("source_host"),
                         "observed_at": c.get("observed_at"), "status_counts": counts,
                         "differences": [d for d in diffs if d["status"] != MATCH],
                         "matching_attributes": sorted(d["attribute"] for d in diffs if d["status"] == MATCH)})
        has_diff = any(r["differences"] for r in rows)
        baseline = baselines.get(name)
        services.append({
            "service": name, "enabled": svc.enabled, "containers": rows, "has_runtime_evidence": bool(rows),
            "has_differences": has_diff,
            "baseline": baseline,
            "baseline_required": has_diff and not baseline,
        })
    unmatched = sorted(c.get("name") for s, cs in containers_by_service.items() if s not in model.services for c in cs)
    return {"compose_project": project, "services": services, "unmatched_runtime_containers": unmatched}

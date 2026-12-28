"""Build an ADM ``ApplicationModel`` from a resolved Compose invocation.

Sensitive values are handed to a ``secret_sink`` (which stores them encrypted
and returns an opaque reference) and replaced in the ADM by that reference and
a keyed fingerprint. The resulting model is safe to serialize, export, display
and (after further minimization) send to an LLM.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from app.compose import model as cm
from app.compose.merge import _split_volume, normalize_mapping_like
from app.compose.resolver import InvocationSpec, compose_config_command
from app.compose.sourcefs import SourceFS
from app.core.redaction import fingerprint

from . import schema as adm

SecretSink = Callable[[str, str], str]

_MODELLED = {
    "image", "build", "command", "entrypoint", "working_dir", "ports", "expose", "volumes", "networks",
    "depends_on", "healthcheck", "restart", "deploy", "mem_limit", "mem_reservation", "cpus", "user",
    "privileged", "cap_add", "cap_drop", "network_mode", "pid", "ipc", "devices", "security_opt",
    "read_only", "labels", "environment", "env_file", "profiles",
}


def _int_or_none(v: Any) -> int | None:
    """Integers (or integer strings) only; anything else is left to the reviewer, never guessed."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def parse_port(item: Any) -> adm.PortMapping:
    if isinstance(item, dict):
        return adm.PortMapping(
            raw=str(item),
            host_ip=item.get("host_ip"),
            published=str(item["published"]) if item.get("published") is not None else None,
            target=item.get("target", ""),
            protocol=str(item.get("protocol", "tcp")),
        )
    s = str(item)
    body, _, proto = s.partition("/")
    parts = body.split(":")
    host_ip = published = None
    if len(parts) == 1:
        target = parts[0]
    elif len(parts) == 2:
        published, target = parts
    else:
        host_ip, published, target = ":".join(parts[:-2]).strip("[]"), parts[-2], parts[-1]
    tgt: int | str = int(target) if target.isdigit() else target
    return adm.PortMapping(raw=s, host_ip=host_ip, published=published or None, target=tgt, protocol=proto or "tcp")


def parse_volume(item: Any) -> adm.VolumeMount:
    if isinstance(item, dict):
        vtype = str(item.get("type", "volume"))
        return adm.VolumeMount(
            raw=str(item),
            type=vtype if vtype in ("volume", "bind", "tmpfs", "npipe", "cluster", "image") else "volume",  # type: ignore[arg-type]
            source=item.get("source"),
            target=str(item.get("target", "")),
            read_only=bool(item.get("read_only", False)),
        )
    s = str(item)
    parts = _split_volume(s)
    if len(parts) == 1:
        return adm.VolumeMount(raw=s, type="anonymous", source=None, target=parts[0])
    source, target = parts[0], parts[1]
    mode = parts[2] if len(parts) > 2 else ""
    is_bind = source.startswith((".", "/", "~", "$")) or bool(re.match(r"^[A-Za-z]:[\\/]", source))
    return adm.VolumeMount(
        raw=s, type="bind" if is_bind else "volume", source=source, target=target,
        read_only="ro" in mode.split(","),
    )


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _healthcheck(hc: Any) -> adm.HealthCheck | None:
    if not isinstance(hc, dict):
        return None
    return adm.HealthCheck(
        test=hc.get("test"),
        interval=hc.get("interval"),
        timeout=hc.get("timeout"),
        retries=hc.get("retries"),
        start_period=hc.get("start_period"),
        disabled=bool(hc.get("disable", False)),
    )


class ADMBuilder:
    def __init__(
        self,
        secret_sink: SecretSink,
        fingerprint_key: bytes,
        sensitivity_overrides: dict[str, bool] | None = None,
    ):
        self.secret_sink = secret_sink
        self.fingerprint_key = fingerprint_key
        # "<context>|<VAR>" -> bool; user reclassification wins over auto-detection.
        self.sensitivity_overrides = sensitivity_overrides or {}

    def _env_var(self, var: cm.EnvVariable, context: str) -> adm.EnvironmentVariable:
        defs: list[adm.EnvironmentVariableDefinition] = []
        effective_index: int | None = None
        sensitive = self.sensitivity_overrides.get(f"{context}|{var.name}", var.is_sensitive)
        for i, c in enumerate(var.candidates):
            secret_ref = fp = None
            raw, resolved = c.raw_value, c.resolved_value
            if sensitive:
                if resolved is not None:
                    secret_ref = self.secret_sink(f"{context}/{var.name}#{i}", resolved)
                    fp = fingerprint(resolved, self.fingerprint_key)
                raw = resolved = None
            defs.append(
                adm.EnvironmentVariableDefinition(
                    variable_name=c.variable_name, scope=c.scope, source_type=c.source_type,
                    source_file=c.source_file, source_line=c.source_line, raw_value=raw,
                    resolved_value=resolved, secret_ref=secret_ref, fingerprint=fp, is_sensitive=sensitive,
                    is_interpolation=c.is_interpolation, references=c.references, precedence=c.precedence,
                    resolution_status=c.resolution_status, note=c.note,
                )
            )
            if c is var.effective:
                effective_index = i
        return adm.EnvironmentVariable(
            name=var.name, status=var.status, is_sensitive=sensitive,
            effective_index=effective_index, definitions=defs,
        )

    def _service(self, svc: cm.ResolvedService) -> adm.Service:
        d = svc.definition
        networks: dict[str, list[str]] = {}
        static_addresses: dict[str, list[str]] = {}
        if d.get("networks") is not None:
            for net, cfg in normalize_mapping_like("networks", d["networks"]).items():
                networks[net] = _str_list((cfg or {}).get("aliases")) if isinstance(cfg, dict) else []
                if isinstance(cfg, dict):
                    addrs = [str(cfg[k]) for k in ("ipv4_address", "ipv6_address") if cfg.get(k)]
                    if addrs:
                        static_addresses[net] = addrs
        depends = []
        if d.get("depends_on") is not None:
            for dep, cfg in normalize_mapping_like("depends_on", d["depends_on"]).items():
                cond = (cfg or {}).get("condition", "service_started") if isinstance(cfg, dict) else "service_started"
                depends.append(adm.Dependency(service=dep, condition=str(cond)))
        deploy = d.get("deploy") if isinstance(d.get("deploy"), dict) else {}
        deploy_res = deploy.get("resources") or {}
        limits, reservations = deploy_res.get("limits") or {}, deploy_res.get("reservations") or {}
        labels = normalize_mapping_like("labels", d["labels"]) if d.get("labels") is not None else {}

        def s(v: Any) -> str | None:
            return None if v is None else str(v)

        return adm.Service(
            name=svc.name,
            enabled=svc.enabled,
            profiles=_str_list(d.get("profiles")),
            defined_in=svc.defined_in,
            image=adm.ImageReference(declared_reference=svc.image, has_build=svc.has_build),
            command=d.get("command"),
            entrypoint=d.get("entrypoint"),
            working_dir=d.get("working_dir"),
            ports=[parse_port(p) for p in d.get("ports") or []],
            expose=_str_list(d.get("expose")),
            volumes=[parse_volume(v) for v in d.get("volumes") or []],
            networks=networks,
            static_addresses=static_addresses,
            depends_on=depends,
            healthcheck=_healthcheck(d.get("healthcheck")),
            restart=d.get("restart"),
            replicas=_int_or_none(deploy.get("replicas") if deploy.get("replicas") is not None else d.get("scale")),
            resources=adm.ResourceConstraint(
                cpu_limit=s(limits.get("cpus") or d.get("cpus")),
                memory_limit=s(limits.get("memory") or d.get("mem_limit")),
                cpu_reservation=s(reservations.get("cpus")),
                memory_reservation=s(reservations.get("memory") or d.get("mem_reservation")),
            ),
            security=adm.SecurityRequirement(
                user=s(d.get("user")),
                privileged=bool(d.get("privileged", False)),
                cap_add=_str_list(d.get("cap_add")),
                cap_drop=_str_list(d.get("cap_drop")),
                network_mode=d.get("network_mode"),
                pid=d.get("pid"),
                ipc=d.get("ipc"),
                devices=[str(x) for x in d.get("devices") or []],
                security_opt=_str_list(d.get("security_opt")),
                read_only_root_fs=bool(d.get("read_only", False)),
            ),
            labels=dict(labels),
            environment={k: self._env_var(v, f"service/{svc.name}") for k, v in svc.environment.items()},
            env_files=[
                adm.EnvironmentSource(
                    declared_path=r.declared_path, resolved_path=r.resolved_path, required=r.required,
                    exists=r.exists, declared_in=r.declared_in, line=r.line,
                )
                for r in svc.env_files
            ],
            provenance={
                k: [adm.AttributeContribution(file=c.file, line=c.line, action=c.action) for c in v]
                for k, v in svc.provenance.items()
            },
            unmodelled_attributes={k: v for k, v in d.items() if k not in _MODELLED},
        )

    def build(
        self,
        resolved: cm.ResolvedInvocation,
        fs: SourceFS,
        spec: InvocationSpec,
        *,
        invocation_name: str = "default",
        project_id: str | None = None,
    ) -> adm.ApplicationModel:
        file_hashes = {p: hashlib.sha256(fs.read_bytes(p)).hexdigest() for p in resolved.files_read}
        invocation = adm.ComposeInvocation(
            name=invocation_name,
            project_name=resolved.project_name,
            project_directory=resolved.project_directory,
            compose_files=[
                adm.ComposeFileRef(path=p, order=i, sha256=file_hashes.get(p))
                for i, p in enumerate(resolved.compose_files)
            ],
            interpolation_env_files=spec.env_files,
            profiles=resolved.profiles,
            interpolation_environment={
                k: self._env_var(v, f"invocation/{invocation_name}") for k, v in resolved.interpolation_env.items()
            },
            equivalent_command=compose_config_command(spec),
        )
        top = resolved.top_level
        return adm.ApplicationModel(
            generated_at=datetime.now(timezone.utc),
            project_id=project_id,
            invocation=invocation,
            services={name: self._service(svc) for name, svc in resolved.services.items()},
            volumes=top.get("volumes") or {},
            networks=top.get("networks") or {},
            secrets=top.get("secrets") or {},
            configs=top.get("configs") or {},
            findings=[
                adm.Finding(
                    code=f.code, severity=f.severity, message=f.message,
                    source_reference=adm.SourceRef(file=f.file, line=f.line),
                    service=f.service, variable=f.variable,
                )
                for f in resolved.findings
            ],
            files_read=[adm.SourceFileRecord(path=p, sha256=h) for p, h in file_hashes.items()],
        )

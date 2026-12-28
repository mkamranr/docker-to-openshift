"""Build an Application Deployment Model (adm/v1) from discovered running containers (`docker inspect`).

Used by the simple "migrate containers" flow: no Compose files or file-system access on the source host
are needed. Every selected container becomes one service; the service name is the Compose service name
when the container has one (so in-cluster hostnames keep working), otherwise the container name.

Secrets: discovery already replaced sensitive values by an encrypted `secret_ref` and a fingerprint.
They stay that way here. Plaintext is read from the SecretStore only when a user reclassifies a
variable as non-sensitive, and stored into it when a plaintext value is reclassified as sensitive.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from app.adm import schema as adm
from app.adm.runtime import value_digest
from app.core.redaction import fingerprint
from app.migration.k8s import dns_label

# Set by the container runtime / image rather than by the application's configuration.
IGNORED_ENV = {"PATH", "HOSTNAME", "HOME"}


class SecretAccess:
    """What the builder needs from the SecretStore."""

    def __init__(self, put: Callable[[str, str], str], get: Callable[[str], str]):
        self.put, self.get = put, get


def service_names(containers: list[tuple[str, dict[str, Any]]]) -> list[str]:
    """Stable, unique DNS-1123 service names for the selected containers (same order)."""
    names: list[str] = []
    used: set[str] = set()
    for name, obs in containers:
        base = dns_label(obs.get("compose_service") or name.lstrip("/"), 50)
        candidate, n = base, 2
        while candidate in used:
            candidate, n = f"{base}-{n}", n + 1
        used.add(candidate)
        names.append(candidate)
    return names


def _env(svc: str, obs_env: dict[str, Any], secrets: SecretAccess, fp_key: bytes,
         overrides: dict[str, bool], image_env: dict[str, str] | None = None) -> dict[str, adm.EnvironmentVariable]:
    out: dict[str, adm.EnvironmentVariable] = {}
    for key in sorted(obs_env):
        if key in IGNORED_ENV:
            continue
        rv = adm.RuntimeEnvValue.model_validate(obs_env[key])
        if (image_env and not rv.is_sensitive and rv.value is not None
                and image_env.get(key) == value_digest(rv.value)):
            continue  # the image's own ENV default: it comes with the image, so it is not target configuration
        sensitive = overrides.get(f"service/{svc}|{key}", rv.is_sensitive)
        value: str | None = None
        ref, fp = rv.secret_ref, rv.fingerprint
        if sensitive:
            if not rv.is_sensitive and rv.value is not None:  # user marked a plaintext value as sensitive
                ref, fp = secrets.put(f"service/{svc}/{key}", rv.value), fingerprint(rv.value, fp_key)
        else:
            value = rv.value
            if rv.is_sensitive and rv.secret_ref:  # user marked an auto-detected secret as non-sensitive
                value, ref, fp = secrets.get(rv.secret_ref), None, None
        status = "resolved" if (value or sensitive) else "empty"
        out[key] = adm.EnvironmentVariable(
            name=key, status=status, is_sensitive=sensitive, effective_index=0,
            definitions=[adm.EnvironmentVariableDefinition(
                variable_name=key, scope="container", source_type="runtime_inspect",
                raw_value=None if sensitive else value, resolved_value=None if sensitive else value,
                secret_ref=ref if sensitive else None, fingerprint=fp if sensitive else None,
                is_sensitive=sensitive, resolution_status="resolved" if (value or sensitive) else "empty",
                note="observed on the running container (docker inspect)",
            )],
        )
    return out


def _defaults(obs: dict[str, Any]) -> tuple[list[str] | None, list[str] | None]:
    """(entrypoint, command) of the container, None where it is the image default.

    Docker resets the image CMD when the entrypoint is overridden, so the command is only dropped together
    with an image-default entrypoint (Kubernetes likewise ignores the image CMD when `command` is set)."""
    image = obs.get("image") or {}
    entrypoint, command = obs.get("entrypoint"), obs.get("command")
    if not image:
        return entrypoint, command
    if entrypoint == image.get("entrypoint"):
        entrypoint = None
        if command == image.get("cmd"):
            command = None
    return entrypoint, command


def _ports(obs: dict[str, Any], image: dict[str, Any]) -> list[adm.PortMapping]:
    """Published ports plus the image's exposed ports: on the Docker network other containers reach a service
    on its exposed ports (e.g. db:5432) without publishing them, so the cluster Service needs them too."""
    ports = [adm.PortMapping.model_validate(p) for p in obs.get("ports") or []]
    seen = {(str(p.target), p.protocol.lower()) for p in ports}
    for spec in image.get("exposed_ports") or []:
        target, _, proto = str(spec).partition("/")
        if target.isdigit() and (target, (proto or "tcp").lower()) not in seen:
            seen.add((target, (proto or "tcp").lower()))
            ports.append(adm.PortMapping(raw=f"{target}/{proto or 'tcp'}", target=int(target), protocol=proto or "tcp"))
    return ports


def _service(name: str, container: str, obs: dict[str, Any], env: dict[str, adm.EnvironmentVariable]) -> adm.Service:
    image = obs.get("image") or {}
    entrypoint, command = _defaults(obs)
    ref = obs.get("image_reference")
    memory = obs.get("memory_limit") or 0
    nano = obs.get("nano_cpus") or 0
    return adm.Service(
        name=name,
        defined_in=[f"container:{container}"],
        image=adm.ImageReference(declared_reference=ref, observed_reference=ref, observed_image_id=obs.get("image_id"),
                                 repo_digests=image.get("repo_digests") or [], matches_declared=True if ref else None),
        command=command,
        entrypoint=entrypoint,
        working_dir=obs.get("working_dir") or None,
        ports=_ports(obs, image),
        volumes=[adm.VolumeMount.model_validate(v) for v in obs.get("mounts") or []],
        networks=dict(obs.get("networks") or {}),
        healthcheck=adm.HealthCheck.model_validate(obs["healthcheck"]) if obs.get("healthcheck") else None,
        restart=obs.get("restart_policy") or None,
        resources=adm.ResourceConstraint(memory_limit=str(memory) if memory > 0 else None,
                                         cpu_limit=str(nano / 1e9) if nano > 0 else None),
        security=adm.SecurityRequirement(user=obs.get("user") or None, privileged=bool(obs.get("privileged")),
                                         cap_add=list(obs.get("cap_add") or []), network_mode=obs.get("network_mode")),
        environment=env,
    )


def build_runtime_model(containers: list[tuple[str, dict[str, Any]]], *, app_name: str, invocation_name: str,
                        project_id: str | None, secrets: SecretAccess, fingerprint_key: bytes,
                        sensitivity_overrides: dict[str, bool] | None = None) -> adm.ApplicationModel:
    """`containers` is [(container name, redacted observation JSON incl. optional "image")] in a stable order."""
    overrides = sensitivity_overrides or {}
    services: dict[str, adm.Service] = {}
    observed: list[adm.ContainerObservation] = []
    images: dict[str, adm.ImageObservation] = {}
    for svc_name, (container, obs) in zip(service_names(containers), containers):
        services[svc_name] = _service(svc_name, container, obs,
                                      _env(svc_name, obs.get("env") or {}, secrets, fingerprint_key, overrides,
                                           (obs.get("image") or {}).get("env_digests")))
        observed.append(adm.ContainerObservation.model_validate({k: v for k, v in obs.items() if k != "image"}))
        if obs.get("image") and obs["image"].get("image_id"):
            images[obs["image"]["image_id"]] = adm.ImageObservation.model_validate(obs["image"])
    findings = [adm.Finding(
        code="RUNTIME_SOURCE", severity="info",
        message="configuration taken from the running containers (docker inspect), not from Compose files; "
                "dependencies between services are not known; command and environment values that only repeat the "
                "image defaults are left to the image")]
    return adm.ApplicationModel(
        generated_at=datetime.now(timezone.utc), project_id=project_id,
        invocation=adm.ComposeInvocation(name=invocation_name, project_name=app_name, project_directory="",
                                         compose_files=[]),
        services=services, containers=observed, images=list(images.values()), findings=findings,
    )

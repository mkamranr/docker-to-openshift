"""Parse ``docker inspect`` output into ADM runtime observations.

Labels are treated as untrusted hints. Sensitive environment values are
redacted immediately (fingerprinted and optionally handed to a secret sink).
"""

from __future__ import annotations

import hashlib
import posixpath
from datetime import datetime, timezone
from typing import Any

from app.core.redaction import classify, fingerprint, redact_url_credentials

from . import schema as adm
from .builder import SecretSink

COMPOSE_PROJECT = "com.docker.compose.project"
COMPOSE_SERVICE = "com.docker.compose.service"
COMPOSE_WORKING_DIR = "com.docker.compose.project.working_dir"
COMPOSE_CONFIG_FILES = "com.docker.compose.project.config_files"


class InspectFormatError(ValueError):
    pass


def parse_config_files_label(value: str | None, working_dir: str | None) -> list[str]:
    """Defensively parse the Compose ``config_files`` label.

    Docker Compose versions have used comma-separated lists; tolerate stray
    whitespace, empty items and duplicates. Relative paths resolve against the
    working directory label. Existence must be verified separately.
    """
    if not value:
        return []
    out: list[str] = []
    for part in value.replace("\n", ",").split(","):
        p = part.strip()
        if not p:
            continue
        if not p.startswith("/") and working_dir:
            p = posixpath.normpath(posixpath.join(working_dir, p))
        if p not in out:
            out.append(p)
    return out


def _as_list(data: Any) -> list[dict]:
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
        raise InspectFormatError("expected a docker inspect JSON object or array of objects")
    return data


def _duration(value: Any) -> str | None:
    """Docker inspect reports healthcheck durations as integer nanoseconds; Compose uses Go durations (`5s`)."""
    if value in (None, 0, ""):
        return None
    if isinstance(value, int) or (isinstance(value, str) and value.isdigit()):
        ns = int(value)
        return f"{ns // 1_000_000_000}s" if ns % 1_000_000_000 == 0 else f"{max(1, ns // 1_000_000)}ms"
    return str(value)


def _ports(port_bindings: dict | None, exposed: dict | None) -> list[adm.PortMapping]:
    out: list[adm.PortMapping] = []
    for key, binds in (port_bindings or {}).items():
        target, _, proto = key.partition("/")
        for b in binds or [{}]:
            host_ip = (b or {}).get("HostIp") or None
            published = (b or {}).get("HostPort") or None
            raw = f"{host_ip + ':' if host_ip else ''}{published + ':' if published else ''}{target}/{proto or 'tcp'}"
            out.append(adm.PortMapping(raw=raw, host_ip=host_ip, published=published,
                                       target=int(target) if target.isdigit() else target, protocol=proto or "tcp"))
    return out


def parse_container_inspect(
    data: Any,
    *,
    fingerprint_key: bytes,
    source_host: str | None = None,
    secret_sink: SecretSink | None = None,
) -> list[adm.ContainerObservation]:
    observed_at = datetime.now(timezone.utc)
    result: list[adm.ContainerObservation] = []
    for item in _as_list(data):
        if "Id" not in item or "Config" not in item:
            raise InspectFormatError("object is not a container inspect result (missing Id/Config)")
        cfg = item.get("Config") or {}
        host = item.get("HostConfig") or {}
        state = item.get("State") or {}
        labels = {str(k): str(v) for k, v in (cfg.get("Labels") or {}).items()}
        name = str(item.get("Name", "")).lstrip("/") or item["Id"][:12]

        env: dict[str, adm.RuntimeEnvValue] = {}
        for entry in cfg.get("Env") or []:
            key, sep, value = str(entry).partition("=")
            if not sep:
                continue
            if classify(key, value):
                ref = secret_sink(f"container/{name}/{key}", value) if secret_sink else None
                env[key] = adm.RuntimeEnvValue(
                    value=None, is_sensitive=True, fingerprint=fingerprint(value, fingerprint_key), secret_ref=ref
                )
            else:
                env[key] = adm.RuntimeEnvValue(value=value)

        mounts = []
        for m in item.get("Mounts") or []:
            mtype = str(m.get("Type", "volume"))
            mounts.append(
                adm.VolumeMount(
                    raw=f"{m.get('Name') or m.get('Source')}:{m.get('Destination')}",
                    type=mtype if mtype in ("volume", "bind", "tmpfs", "npipe", "cluster", "image") else "volume",  # type: ignore[arg-type]
                    source=m.get("Name") or m.get("Source"),
                    target=str(m.get("Destination", "")),
                    read_only=not m.get("RW", True),
                )
            )
        networks = {
            net: [str(a) for a in (cfg_n or {}).get("Aliases") or []]
            for net, cfg_n in ((item.get("NetworkSettings") or {}).get("Networks") or {}).items()
        }
        hc = cfg.get("Healthcheck")
        restart = (host.get("RestartPolicy") or {}).get("Name") or None

        def redact_args(args: Any) -> list[str] | None:
            if args is None:
                return None
            return [redact_url_credentials(str(a)) for a in (args if isinstance(args, list) else [args])]

        working_dir_label = labels.get(COMPOSE_WORKING_DIR)
        result.append(
            adm.ContainerObservation(
                container_id=item["Id"],
                name=name,
                state=state.get("Status"),
                source_host=source_host,
                observed_at=observed_at,
                image_reference=cfg.get("Image"),
                image_id=item.get("Image"),
                created=item.get("Created"),
                started_at=state.get("StartedAt"),
                command=redact_args(cfg.get("Cmd")),
                entrypoint=redact_args(cfg.get("Entrypoint")),
                user=cfg.get("User") or None,
                working_dir=cfg.get("WorkingDir") or None,
                env=env,
                labels=labels,
                compose_project=labels.get(COMPOSE_PROJECT),
                compose_service=labels.get(COMPOSE_SERVICE),
                compose_working_dir=working_dir_label,
                compose_config_files=parse_config_files_label(labels.get(COMPOSE_CONFIG_FILES), working_dir_label),
                ports=_ports(host.get("PortBindings"), cfg.get("ExposedPorts")),
                mounts=mounts,
                networks=networks,
                restart_policy=restart,
                privileged=bool(host.get("Privileged", False)),
                network_mode=host.get("NetworkMode"),
                cap_add=[str(c) for c in host.get("CapAdd") or []],
                healthcheck=adm.HealthCheck(
                    test=hc.get("Test"),
                    interval=_duration(hc.get("Interval")),
                    timeout=_duration(hc.get("Timeout")),
                    start_period=_duration(hc.get("StartPeriod")),
                    retries=hc.get("Retries"),
                ) if isinstance(hc, dict) else None,
                memory_limit=host.get("Memory") or None,
                nano_cpus=host.get("NanoCpus") or None,
            )
        )
    return result


def value_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def env_digests(env: Any) -> dict[str, str]:
    """Image `Config.Env` as {name: sha256(value)}; the values themselves are not kept."""
    out: dict[str, str] = {}
    for entry in env or []:
        key, sep, value = str(entry).partition("=")
        if sep:
            out[key] = value_digest(value)
    return out


def parse_image_inspect(data: Any, source_location: str | None = None) -> list[adm.ImageObservation]:
    result: list[adm.ImageObservation] = []
    for item in _as_list(data):
        if "Id" not in item or ("RepoTags" not in item and "Architecture" not in item):
            raise InspectFormatError("object is not an image inspect result")
        cfg = item.get("Config") or {}
        result.append(
            adm.ImageObservation(
                image_id=item["Id"],
                repo_tags=list(item.get("RepoTags") or []),
                repo_digests=list(item.get("RepoDigests") or []),
                os=item.get("Os"),
                architecture=item.get("Architecture"),
                variant=item.get("Variant"),
                size=item.get("Size"),
                created=item.get("Created"),
                entrypoint=cfg.get("Entrypoint"),
                cmd=cfg.get("Cmd"),
                user=cfg.get("User") or None,
                env_digests=env_digests(cfg.get("Env")),
                exposed_ports=sorted((cfg.get("ExposedPorts") or {}).keys()),
                volumes=sorted((cfg.get("Volumes") or {}).keys()),
                labels={str(k): str(v) for k, v in (cfg.get("Labels") or {}).items()},
                source_location=source_location,
            )
        )
    return result


def compare_image_reference(
    declared: str | None, container: adm.ContainerObservation, images: list[adm.ImageObservation]
) -> adm.ImageReference:
    """Compare a Compose-declared image reference with what the container actually runs (spec §2.1 E)."""
    image = next((i for i in images if i.image_id == container.image_id), None)
    tags = image.repo_tags if image else []

    def norm(ref: str) -> str:
        r = ref
        if r.startswith("docker.io/"):
            r = r[len("docker.io/"):]
        if r.startswith("library/"):
            r = r[len("library/"):]
        last = r.rsplit("/", 1)[-1]
        if ":" not in last and "@" not in last:
            r += ":latest"
        return r

    matches: bool | None = None
    if declared:
        candidates = {norm(t) for t in tags} | ({norm(container.image_reference)} if container.image_reference else set())
        matches = norm(declared) in candidates
    return adm.ImageReference(
        declared_reference=declared,
        observed_reference=container.image_reference,
        observed_image_id=container.image_id,
        repo_digests=image.repo_digests if image else [],
        matches_declared=matches,
    )

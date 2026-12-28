"""Cross-check the platform's Compose resolution against `docker compose config` (spec §5.4).

The CLI output is the authoritative normalisation *as seen by the source host's Compose
CLI and the connector's (non-interactive) shell environment*. The platform's own resolution
keeps source provenance that the normalised output loses, so neither replaces the other:
differences are reported for review.

The CLI output contains plaintext values. It is compared in memory only: sensitive values
are compared by keyed fingerprint and never appear in the report; non-sensitive values may.
"""

from __future__ import annotations

import posixpath
import shlex
from typing import Any

from app.adm import schema as adm
from app.core.redaction import MASK, classify, fingerprint

MATCH, DIFFERS, PLATFORM_ONLY, CLI_ONLY = "match", "differs", "platform_only", "cli_only"
EXPECTED = "expected_override"  # value depends on a platform-side invocation override the CLI never saw


def _row(attribute: str, platform: Any, cli: Any, status: str, note: str | None = None,
         sensitive: bool = False) -> dict[str, Any]:
    return {"attribute": attribute, "platform": platform, "cli": cli, "status": status, "sensitive": sensitive,
            "note": note}


def _cmp(attribute: str, platform: Any, cli: Any) -> dict[str, Any]:
    empty = (None, [], "", {})
    if platform in empty and cli in empty:
        return _row(attribute, None, None, MATCH)
    if platform in empty:
        return _row(attribute, None, cli, CLI_ONLY)
    if cli in empty:
        return _row(attribute, platform, None, PLATFORM_ONLY)
    return _row(attribute, platform, cli, MATCH if platform == cli else DIFFERS)


def _argv(v: Any) -> list[str] | None:
    if v is None:
        return None
    if isinstance(v, list):
        return [str(x) for x in v]
    try:
        return shlex.split(str(v))
    except ValueError:
        return str(v).split()


def _abs(source: str | None, project_dir: str) -> str | None:
    if not source:
        return source
    if source.startswith("~"):
        return source  # home expansion depends on the connector account; compared verbatim
    return posixpath.normpath(source if source.startswith("/") else posixpath.join(project_dir, source))


def _ports(service: adm.Service, cli: dict[str, Any]) -> dict[str, Any]:
    def key(host_ip: Any, published: Any, target: Any, protocol: Any) -> str:
        pub = f"{published}" if published not in (None, "") else ""
        ip = f"{host_ip}:" if host_ip else ""
        return f"{ip}{pub + ':' if pub else ''}{target}/{protocol or 'tcp'}"

    platform = sorted(key(p.host_ip, p.published, p.target, p.protocol) for p in service.ports)
    observed = sorted(key(p.get("host_ip"), p.get("published"), p.get("target"), p.get("protocol"))
                      for p in cli.get("ports") or [] if isinstance(p, dict))
    row = _cmp("ports", platform or None, observed or None)
    if row["status"] == DIFFERS and any("-" in str(p.published or "") for p in service.ports):
        row["note"] = "port ranges are expanded by the CLI; review manually"
    return row


def _volumes(service: adm.Service, cli: dict[str, Any], project_dir: str) -> list[dict[str, Any]]:
    def norm(vtype: str, source: str | None) -> str:
        if vtype == "bind":
            return f"bind:{_abs(source, project_dir) or ''}"
        if vtype == "anonymous" or (vtype == "volume" and not source):
            return "volume:"
        return f"{vtype}:{source or ''}"

    platform = {v.target: (norm(v.type, v.source), v.read_only) for v in service.volumes}
    observed = {str(v.get("target")): (norm(str(v.get("type")), v.get("source")), bool(v.get("read_only")))
                for v in cli.get("volumes") or [] if isinstance(v, dict)}
    rows = []
    for target in sorted(set(platform) | set(observed)):
        p, c = platform.get(target), observed.get(target)
        rows.append(_cmp(f"volumes.{target}", f"{p[0]}{' (ro)' if p[1] else ''}" if p else None,
                         f"{c[0]}{' (ro)' if c[1] else ''}" if c else None))
    return rows


def _networks(service: adm.Service, cli: dict[str, Any]) -> dict[str, Any]:
    platform = sorted(service.networks) or (["default"] if not service.security.network_mode else [])
    nets = cli.get("networks")
    observed = sorted(nets.keys()) if isinstance(nets, dict) else sorted(nets or [])
    if not observed and not cli.get("network_mode"):
        observed = ["default"]
    return _cmp("networks", platform or None, observed or None)


def _environment(service: adm.Service, cli: dict[str, Any], fp_key: bytes,
                 overridden: set[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    raw = cli.get("environment") or {}
    if isinstance(raw, list):  # defensive: list form "K=V"
        raw = dict(e.split("=", 1) if "=" in e else (e, None) for e in raw)
    for name in sorted(set(service.environment) | set(raw)):
        var = service.environment.get(name)
        attr = f"environment.{name}"
        d = var.definitions[var.effective_index] if var and var.effective_index is not None else None
        cli_present = name in raw
        cli_value = None if raw.get(name) is None else str(raw.get(name))
        sensitive = bool(var and var.is_sensitive) or (cli_value is not None and classify(name, cli_value))
        if var is None:
            rows.append(_row(attr, None, MASK if sensitive else cli_value, CLI_ONLY,
                             "not in the platform's resolution", sensitive))
            continue
        if not cli_present:
            rows.append(_row(attr, MASK if sensitive else (d.resolved_value if d else None), None, PLATFORM_ONLY,
                             None, sensitive))
            continue
        expected = d is not None and (bool(set(d.references) & overridden) or d.source_type == "invocation_override")
        if d is None or (d.resolved_value is None and d.fingerprint is None):
            rows.append(_row(attr, None, MASK if sensitive else cli_value,
                             DIFFERS if cli_value not in (None, "") else MATCH, "unresolved on the platform", sensitive))
            continue
        if sensitive:
            pfp = d.fingerprint or (fingerprint(d.resolved_value, fp_key) if d.resolved_value is not None else None)
            cfp = fingerprint(cli_value, fp_key) if cli_value is not None else None
            same = pfp is not None and pfp == cfp
            rows.append(_row(attr, MASK, MASK, MATCH if same else (EXPECTED if expected else DIFFERS),
                             "compared by fingerprint", True))
        else:
            same = d.resolved_value == cli_value
            rows.append(_row(attr, d.resolved_value, cli_value, MATCH if same else (EXPECTED if expected else DIFFERS),
                             "depends on a platform invocation override" if expected and not same else None))
    return rows


def compare_service(service: adm.Service, cli: dict[str, Any], *, project_dir: str, fp_key: bytes,
                    overridden: set[str]) -> list[dict[str, Any]]:
    rows = [
        _cmp("image", service.image.declared_reference, cli.get("image")),
        _cmp("command", _argv(service.command), _argv(cli.get("command"))),
        _cmp("entrypoint", _argv(service.entrypoint), _argv(cli.get("entrypoint"))),
        _cmp("user", service.security.user, cli.get("user")),
        _cmp("working_dir", service.working_dir, cli.get("working_dir")),
        _cmp("restart", service.restart, cli.get("restart")),
        _cmp("privileged", service.security.privileged or None, cli.get("privileged") or None),
        _cmp("network_mode", service.security.network_mode, cli.get("network_mode")),
        _ports(service, cli),
        _networks(service, cli),
        *_volumes(service, cli, project_dir),
        *_environment(service, cli, fp_key, overridden),
    ]
    return rows


def compare_with_cli(model: adm.ApplicationModel, cli_config: dict[str, Any], *, fp_key: bytes,
                     unset_variables: list[str]) -> dict[str, Any]:
    inv = model.invocation
    project_dir = inv.project_directory if inv else "/"
    overridden = {n for n, v in (inv.interpolation_environment.items() if inv else [])
                  if any(d.source_type == "invocation_override" for d in v.definitions)}
    cli_services: dict[str, Any] = cli_config.get("services") or {}
    enabled = {n for n, s in model.services.items() if s.enabled}
    services: list[dict[str, Any]] = []
    for name in sorted(enabled | set(cli_services)):
        if name not in cli_services:
            services.append({"service": name, "status": PLATFORM_ONLY, "differences": [], "matching_attributes": [],
                             "note": "service is not in the CLI output (profile or file selection differs)"})
            continue
        if name not in enabled:
            services.append({"service": name, "status": CLI_ONLY, "differences": [], "matching_attributes": [],
                             "note": "service is disabled or absent in the platform's resolution"})
            continue
        rows = compare_service(model.services[name], cli_services[name] or {}, project_dir=project_dir,
                               fp_key=fp_key, overridden=overridden)
        diffs = [r for r in rows if r["status"] != MATCH]
        status = DIFFERS if any(r["status"] != EXPECTED for r in diffs) else (EXPECTED if diffs else MATCH)
        services.append({"service": name, "status": status, "differences": diffs,
                         "matching_attributes": sorted(r["attribute"] for r in rows if r["status"] == MATCH)})
    cli_name = cli_config.get("name")
    project_row = {"platform": inv.project_name, "cli": cli_name} if inv and cli_name and cli_name != inv.project_name else None
    differing = [s["service"] for s in services if s["status"] in (DIFFERS, PLATFORM_ONLY, CLI_ONLY)]
    status = "differences" if differing or project_row else ("partial" if unset_variables else "match")
    notes = ["The CLI resolves variables from the connector's non-interactive shell environment, which can differ "
             "from the environment used when the application was started."]
    if unset_variables:
        notes.append("Variables not set in the connector environment were treated as empty by the CLI; the "
                     "effective model is only partially confirmed.")
    return {
        "status": status,
        "services": services,
        "differing_services": differing,
        "project_name_mismatch": project_row,
        "unset_in_connector_environment": unset_variables,
        "platform_overrides_not_applied_by_cli": sorted(overridden),
        "notes": notes,
    }

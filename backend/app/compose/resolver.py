"""Resolve a Compose invocation into an effective, provenance-preserving model.

Equivalent in intent to::

    docker compose --project-directory <dir> [--env-file <f> ...] \
        -f <file1> -f <file2> ... [--profile <p> ...] config

but it retains, for every service and variable, *where* each value came from
and what it overrode. Service environments are resolved independently: there
is never a project-wide environment dictionary.

Compose semantics implemented
-----------------------------
* Interpolation environment = explicit invocation overrides (shell scope)
  > ``--env-file`` files (later wins) — or, when none are given, the
  ``.env`` in the project directory.
* Each Compose file is interpolated, then merged in order (see ``merge.py``).
* Relative paths (e.g. ``env_file``) resolve against the project directory,
  which defaults to the directory of the first Compose file.
* Container environment for a service = ``env_file`` entries (in list order,
  later wins) overridden by ``environment`` entries. ``environment`` values are
  interpolated with the *interpolation* environment, not with ``env_file``.
* ``environment`` keys without a value take their value from the
  interpolation environment; if absent they are flagged, never invented.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

from app.core.redaction import classify

from .dotenv import ParsedEnvFile, parse_env_file
from .interpolation import InterpolationResult, LookupHit, interpolate
from .merge import (
    REPLACE_KEYS,
    merge_mapping,
    merge_values,
    normalize_mapping_like,
    scalar_to_str,
    to_plain,
)
from .model import (
    AttributeContribution,
    EnvCandidate,
    EnvFileRef,
    EnvVariable,
    Finding,
    InterpolationUse,
    ResolvedInvocation,
    ResolvedService,
)
from .sourcefs import PathOutsideRootError, SourceFS
from .yaml_loader import ComposeYAMLError, LocDict, LocList, Override, Reset, load_compose_yaml

TOP_LEVEL_MERGED = ("networks", "volumes", "secrets", "configs")


@dataclass
class InvocationSpec:
    compose_files: list[str]
    project_directory: str | None = None
    env_files: list[str] | None = None  # None => default "<project_dir>/.env"
    profiles: list[str] = field(default_factory=list)
    project_name: str | None = None
    overrides: dict[str, str] = field(default_factory=dict)


@dataclass
class _EnvFileDecl:
    path: str
    required: bool
    file: str
    line: int | None


@dataclass
class _ServiceAccumulator:
    definition: LocDict | None = None
    provenance: dict[str, list[AttributeContribution]] = field(default_factory=dict)
    env_candidates: list[EnvCandidate] = field(default_factory=list)
    env_file_decls: dict[str, _EnvFileDecl] = field(default_factory=dict)
    defined_in: list[str] = field(default_factory=list)


class ComposeResolver:
    def __init__(self, fs: SourceFS, spec: InvocationSpec):
        if not spec.compose_files:
            raise ValueError("an invocation requires at least one Compose file")
        self.fs = fs
        self.spec = spec
        self.findings: list[Finding] = []
        self.files_read: list[str] = []
        self.uses: list[InterpolationUse] = []
        first = spec.compose_files[0]
        self.project_dir = (
            spec.project_directory.rstrip("/") if spec.project_directory is not None else fs.dirname(first)
        )
        self.interp_env: dict[str, EnvVariable] = {}

    # ------------------------------------------------------------------ helpers
    def _finding(self, code: str, severity: str, message: str, **kw: Any) -> None:
        self.findings.append(Finding(code=code, severity=severity, message=message, **kw))  # type: ignore[arg-type]

    def _resolve_path(self, rel: str) -> str | None:
        try:
            return self.fs.join(self.project_dir, rel)
        except PathOutsideRootError:
            return None

    def _read(self, path: str) -> str | None:
        if not self.fs.exists(path):
            return None
        if path not in self.files_read:
            self.files_read.append(path)
        return self.fs.read_text(path)

    def lookup(self, name: str) -> LookupHit | None:
        var = self.interp_env.get(name)
        if var is None or var.effective is None or var.effective.resolved_value is None:
            return None
        c = var.effective
        src = "invocation override" if c.source_type == "invocation_override" else f"{c.source_file}:{c.source_line}"
        return LookupHit(c.resolved_value, src)

    # ------------------------------------------------ interpolation environment
    def _build_interpolation_env(self) -> None:
        candidates: dict[str, list[EnvCandidate]] = {}

        if self.spec.env_files is None:
            default = self._resolve_path(".env")
            env_paths = [default] if default and self.fs.exists(default) else []
        else:
            env_paths = []
            for p in self.spec.env_files:
                resolved = self._resolve_path(p)
                if resolved is None:
                    self._finding("ENV_FILE_OUTSIDE_ROOT", "high", f"--env-file {p!r} escapes the project root", file=p)
                elif not self.fs.exists(resolved):
                    self._finding("ENV_FILE_MISSING", "high", f"interpolation env file {p!r} not found", file=p)
                else:
                    env_paths.append(resolved)

        overrides_hit = lambda n: (  # noqa: E731
            LookupHit(self.spec.overrides[n], "invocation override") if n in self.spec.overrides else None
        )
        loaded: dict[str, LookupHit] = {}

        def fallback(name: str) -> LookupHit | None:
            return overrides_hit(name) or loaded.get(name)

        for path in env_paths:
            parsed = parse_env_file(path, self._read(path) or "", fallback)
            self._report_env_parse(parsed, service=None)
            for e in parsed.entries:
                cand = _candidate_from_env_entry(e, path, scope="compose_invocation", source_type="interpolation_env_file")
                candidates.setdefault(e.key, []).append(cand)
                if e.value is not None:
                    loaded[e.key] = LookupHit(e.value, f"{path}:{e.line}")

        for name, value in self.spec.overrides.items():
            candidates.setdefault(name, []).append(
                EnvCandidate(
                    variable_name=name, scope="compose_invocation", source_type="invocation_override",
                    source_file=None, source_line=None, raw_value=value, resolved_value=value,
                    is_interpolation=False, resolution_status="empty" if value == "" else "resolved",
                )
            )

        for name, cands in candidates.items():
            self.interp_env[name] = _choose_effective(name, cands)

    def _report_env_parse(self, parsed: ParsedEnvFile, service: str | None) -> None:
        for err in parsed.errors:
            self._finding("ENV_PARSE_ERROR", "medium", err.message, file=parsed.path, line=err.line, service=service)
        for e in parsed.entries:
            for issue in e.issues:
                sev = "medium" if issue.kind == "unset" else "high"
                self._finding(
                    f"INTERP_{issue.kind.upper()}", sev, f"{parsed.path}: {issue.message}",
                    file=parsed.path, line=e.line, service=service, variable=issue.variable,
                )

    # ------------------------------------------------------- tree interpolation
    def _interp_tree(self, node: Any, file: str, path: str, line: int | None) -> Any:
        if isinstance(node, str):
            res = interpolate(node, self.lookup)
            self._record_uses(res, file, path, line)
            return res.value
        if isinstance(node, Override):
            return Override(self._interp_tree(node.value, file, path, line))
        if isinstance(node, LocDict):
            out = LocDict()
            out.line = node.line
            for k, v in node.items():
                kl = node.key_lines.get(k, line)
                out[k] = self._interp_tree(v, file, f"{path}.{k}" if path else str(k), kl)
                out.key_lines[k] = kl
            return out
        if isinstance(node, LocList):
            out_l = LocList()
            out_l.line = node.line
            for i, v in enumerate(node):
                il = node.item_lines[i] if i < len(node.item_lines) else line
                out_l.append(self._interp_tree(v, file, f"{path}[{i}]", il))
                out_l.item_lines.append(il)
            return out_l
        return node

    def _record_uses(self, res: InterpolationResult, file: str, path: str, line: int | None) -> None:
        for ref in res.references:
            self.uses.append(
                InterpolationUse(ref.name, file, line, path, ref.found, ref.used_fallback, ref.source)
            )
        service = path.split(".")[1] if path.startswith("services.") else None
        for issue in res.issues:
            sev = {"unset": "medium", "required": "high", "syntax": "high"}[issue.kind]
            self._finding(
                f"INTERP_{issue.kind.upper()}", sev, f"{path}: {issue.message}",
                file=file, line=line, service=service, variable=issue.variable,
            )

    # ---------------------------------------------------------------- services
    def _collect_service_env(
        self, acc: _ServiceAccumulator, svc_name: str, raw: LocDict, interp: LocDict, file: str
    ) -> None:
        raw_env = raw.get("environment")
        if isinstance(raw_env, (Reset, Override)):
            acc.env_candidates = [c for c in acc.env_candidates if c.source_type != "compose_environment"]
        if raw_env is not None and not isinstance(raw_env, Reset):
            env_raw = normalize_mapping_like("environment", raw_env.value if isinstance(raw_env, Override) else raw_env)
            for key, raw_value in env_raw.items():
                line = env_raw.key_lines.get(key)
                if isinstance(raw_value, Reset):
                    acc.env_candidates = [
                        c for c in acc.env_candidates
                        if not (c.source_type == "compose_environment" and c.variable_name == key)
                    ]
                    continue
                if isinstance(raw_value, Override):
                    raw_value = scalar_to_str(raw_value.value)
                if raw_value is None:
                    hit = self.lookup(key)
                    acc.env_candidates.append(
                        EnvCandidate(
                            variable_name=key, scope="service", source_type="compose_environment",
                            source_file=file, source_line=line, raw_value=None,
                            resolved_value=hit.value if hit else None, is_interpolation=True,
                            resolution_status=("empty" if hit and hit.value == "" else "resolved") if hit else "unresolved",
                            references=[key],
                            note=(f"value taken from interpolation environment ({hit.source})" if hit
                                  else "declared without a value and not found in the interpolation environment"),
                        )
                    )
                    continue
                res = interpolate(raw_value, self.lookup)
                unresolved = any(i.kind in ("unset", "required") for i in res.issues)
                status = "error" if any(i.kind == "syntax" for i in res.issues) else (
                    "unresolved" if unresolved else ("empty" if res.value == "" else "resolved")
                )
                acc.env_candidates.append(
                    EnvCandidate(
                        variable_name=key, scope="service", source_type="compose_environment",
                        source_file=file, source_line=line, raw_value=raw_value, resolved_value=res.value,
                        is_interpolation=bool(res.references), resolution_status=status,
                        references=sorted({r.name for r in res.references}),
                        note="; ".join(i.message for i in res.issues) or None,
                    )
                )

        raw_ef = raw.get("env_file")
        if isinstance(raw_ef, (Reset, Override)):
            acc.env_file_decls = {}
        ef = interp.get("env_file")
        if ef is not None and not isinstance(ef, Reset):
            ef_val = ef.value if isinstance(ef, Override) else ef
            items = ef_val if isinstance(ef_val, list) else [ef_val]
            item_lines = getattr(ef_val, "item_lines", [])
            for i, item in enumerate(items):
                line = item_lines[i] if i < len(item_lines) else interp.key_lines.get("env_file")
                if isinstance(item, dict):
                    path = str(item.get("path", ""))
                    required = bool(item.get("required", True))
                else:
                    path, required = str(item), True
                acc.env_file_decls.pop(path, None)  # re-declared later => moves to end (later wins)
                acc.env_file_decls[path] = _EnvFileDecl(path, required, file, line)

    def _merge_service(self, acc: _ServiceAccumulator, raw: LocDict, interp: LocDict, file: str) -> None:
        for attr, value in raw.items():
            line = raw.key_lines.get(attr)
            existing = acc.definition is not None and attr in acc.definition
            if not existing:
                action = "defined"
            elif isinstance(value, Reset):
                action = "reset"
            elif isinstance(value, Override) or attr in REPLACE_KEYS or not isinstance(value, (dict, list)):
                action = "overridden"
            else:
                action = "merged"
            acc.provenance.setdefault(str(attr), []).append(AttributeContribution(file, line, action))
        if acc.definition is None:
            acc.definition = merge_mapping(LocDict(), interp)
        else:
            acc.definition = merge_mapping(acc.definition, interp)
        acc.defined_in.append(file)

    def _finalize_service(self, name: str, acc: _ServiceAccumulator, profiles: set[str]) -> ResolvedService:
        definition = acc.definition or LocDict()
        svc_profiles = [str(p) for p in (definition.get("profiles") or [])]
        enabled = not svc_profiles or bool(profiles.intersection(svc_profiles))
        if not enabled:
            self._finding(
                "SERVICE_DISABLED_BY_PROFILE", "info",
                f"service {name!r} requires profile(s) {svc_profiles} which are not active", service=name,
            )

        # env_file entries (lowest precedence), in final declared order.
        env_refs: list[EnvFileRef] = []
        candidates: list[EnvCandidate] = []
        for decl in acc.env_file_decls.values():
            resolved = self._resolve_path(decl.path)
            exists = bool(resolved) and self.fs.exists(resolved)  # type: ignore[arg-type]
            env_refs.append(EnvFileRef(decl.path, resolved, decl.required, exists, decl.file, decl.line))
            if resolved is None:
                self._finding("ENV_FILE_OUTSIDE_ROOT", "high", f"env_file {decl.path!r} escapes the project root",
                              file=decl.file, line=decl.line, service=name)
                continue
            if not exists:
                if decl.required:
                    self._finding("ENV_FILE_MISSING", "high",
                                  f"service {name!r}: required env_file {decl.path!r} not found (resolved to {resolved!r})",
                                  file=decl.file, line=decl.line, service=name)
                else:
                    self._finding("ENV_FILE_OPTIONAL_MISSING", "info",
                                  f"service {name!r}: optional env_file {decl.path!r} not present",
                                  file=decl.file, line=decl.line, service=name)
                continue
            parsed = parse_env_file(resolved, self._read(resolved) or "", self.lookup)
            self._report_env_parse(parsed, service=name)
            for e in parsed.entries:
                candidates.append(_candidate_from_env_entry(e, resolved, scope="service", source_type="env_file"))

        candidates.extend(acc.env_candidates)
        by_name: dict[str, list[EnvCandidate]] = {}
        for c in candidates:
            by_name.setdefault(c.variable_name, []).append(c)
        environment: dict[str, EnvVariable] = {}
        for var_name, cands in by_name.items():
            var = _choose_effective(var_name, cands)
            environment[var_name] = var
            if var.status in ("unresolved", "needs_review", "error"):
                self._finding(
                    "ENV_UNRESOLVED" if var.status != "needs_review" else "ENV_NEEDS_REVIEW",
                    "medium",
                    f"service {name!r}: variable {var_name} is {var.status.replace('_', ' ')}",
                    service=name, variable=var_name,
                    file=(var.effective or cands[-1]).source_file,
                    line=(var.effective or cands[-1]).source_line,
                )

        image = definition.get("image")
        has_build = "build" in definition
        if has_build and not image:
            self._finding("BUILD_WITHOUT_IMAGE", "high",
                          f"service {name!r} declares build: without image:. The platform never builds; "
                          "the observed runtime image must be identified for image-preserving migration.",
                          service=name, file=(acc.provenance.get("build") or [None])[-1].file if acc.provenance.get("build") else None)
        elif has_build:
            self._finding("BUILD_WITH_IMAGE", "info",
                          f"service {name!r} declares build: and image: {image!r}; the existing image is used and never rebuilt.",
                          service=name)
        elif not image and enabled:
            self._finding("NO_IMAGE", "critical", f"service {name!r} has neither image: nor build:", service=name)
        if "extends" in definition:
            self._finding("UNSUPPORTED_EXTENDS", "medium",
                          f"service {name!r} uses extends:, which is not yet resolved; review the effective definition manually.",
                          service=name)

        return ResolvedService(
            name=name,
            definition=to_plain(definition),
            provenance=acc.provenance,
            environment=environment,
            env_files=env_refs,
            defined_in=acc.defined_in,
            enabled=enabled,
            image=str(image) if image else None,
            has_build=has_build,
        )

    # -------------------------------------------------------------------- main
    def resolve(self) -> ResolvedInvocation:
        self._build_interpolation_env()

        services: dict[str, _ServiceAccumulator] = {}
        top_level: dict[str, Any] = {}
        top_name: str | None = None

        for file in self.spec.compose_files:
            text = self._read(file)
            if text is None:
                self._finding("COMPOSE_FILE_MISSING", "critical", f"Compose file {file!r} not found", file=file)
                continue
            try:
                raw = load_compose_yaml(text)
            except ComposeYAMLError as exc:
                self._finding("COMPOSE_PARSE_ERROR", "critical", str(exc), file=file, line=exc.line)
                continue
            if raw is None:
                raw = LocDict()
            if not isinstance(raw, LocDict):
                self._finding("NOT_A_COMPOSE_FILE", "high", "document root is not a mapping", file=file)
                continue
            if "include" in raw:
                self._finding("UNSUPPORTED_INCLUDE", "medium",
                              "top-level include: is not yet resolved; add the included files to the invocation explicitly.",
                              file=file, line=raw.key_lines.get("include"))
            interp = self._interp_tree(raw, file, "", raw.line)

            if "name" in interp and interp["name"]:
                top_name = str(interp["name"])
            for key in TOP_LEVEL_MERGED:
                if key in interp and isinstance(interp[key], dict):
                    top_level[key] = merge_values(key, top_level.get(key), interp[key], path="top")
            raw_services = raw.get("services") or LocDict()
            interp_services = interp.get("services") or LocDict()
            if not isinstance(raw_services, dict):
                self._finding("NOT_A_COMPOSE_FILE", "high", "services: must be a mapping", file=file)
                continue
            for svc_name, raw_svc in raw_services.items():
                svc_name = str(svc_name)
                acc = services.setdefault(svc_name, _ServiceAccumulator())
                if isinstance(raw_svc, Reset):
                    services[svc_name] = _ServiceAccumulator()
                    continue
                if raw_svc is None:
                    raw_svc = LocDict()
                if isinstance(raw_svc, Override):
                    services[svc_name] = acc = _ServiceAccumulator()
                    raw_svc = raw_svc.value
                interp_svc = interp_services.get(svc_name)
                if isinstance(interp_svc, Override):
                    interp_svc = interp_svc.value
                if not isinstance(raw_svc, LocDict) or not isinstance(interp_svc, LocDict):
                    self._finding("NOT_A_COMPOSE_FILE", "high", f"service {svc_name!r} must be a mapping", file=file)
                    continue
                self._collect_service_env(acc, svc_name, raw_svc, interp_svc, file)
                self._merge_service(acc, raw_svc, interp_svc, file)

        profiles = set(self.spec.profiles)
        if not profiles:
            hit = self.lookup("COMPOSE_PROFILES")
            if hit and hit.value:
                profiles = {p.strip() for p in hit.value.split(",") if p.strip()}
                self._finding("PROFILES_FROM_ENV", "info", f"profiles {sorted(profiles)} taken from COMPOSE_PROFILES ({hit.source})")

        resolved_services = {name: self._finalize_service(name, acc, profiles) for name, acc in services.items()}

        project_name = self.spec.project_name
        if not project_name:
            hit = self.lookup("COMPOSE_PROJECT_NAME")
            project_name = hit.value if hit and hit.value else top_name
        if not project_name:
            project_name = posixpath.basename(self.project_dir.rstrip("/")) or "default"
        project_name = re.sub(r"[^a-z0-9_-]", "", project_name.lower()) or "default"

        return ResolvedInvocation(
            project_name=project_name,
            project_directory=self.project_dir,
            compose_files=list(self.spec.compose_files),
            profiles=sorted(profiles),
            interpolation_env=self.interp_env,
            interpolation_uses=self.uses,
            services=resolved_services,
            top_level=to_plain(top_level),
            findings=self.findings,
            files_read=self.files_read,
        )


def _candidate_from_env_entry(e: Any, path: str, scope: str, source_type: str) -> EnvCandidate:
    if e.is_bare:
        status = ("empty" if e.value == "" else "resolved") if e.value is not None else "unresolved"
        note = (f"bare key; value taken from {e.bare_source}" if e.value is not None
                else "bare key not found in the environment; omitted by Compose")
    else:
        unresolved = any(i.kind in ("unset", "required") for i in e.issues)
        status = "unresolved" if unresolved else ("empty" if e.value == "" else "resolved")
        note = "; ".join(i.message for i in e.issues) or None
    return EnvCandidate(
        variable_name=e.key, scope=scope, source_type=source_type,  # type: ignore[arg-type]
        source_file=path, source_line=e.line, raw_value=e.raw_value, resolved_value=e.value,
        is_interpolation=bool(e.references) or e.is_bare, resolution_status=status,  # type: ignore[arg-type]
        references=sorted({r.name for r in e.references}), note=note,
    )


def _choose_effective(name: str, cands: list[EnvCandidate]) -> EnvVariable:
    """Pick the winning candidate per Compose precedence (candidates are low→high).

    * A bare key that could not be resolved never wins; if it would have been
      the highest-precedence definition the variable is flagged for review.
    * An explicit value that interpolated to blank because a variable is unset
      *does* win (this is what Compose does) but is reported as unresolved.
    """
    for i, c in enumerate(cands):
        c.precedence = (i + 1) * 10
        c.is_sensitive = classify(name, c.resolved_value)
    effective: EnvCandidate | None = None
    skipped_bare_after_winner = False
    for c in cands:
        if c.raw_value is None and c.resolved_value is None:
            if effective is not None:
                skipped_bare_after_winner = True
            continue
        effective = c
        skipped_bare_after_winner = False
    if effective is None:
        status = "unresolved"
    elif skipped_bare_after_winner:
        status = "needs_review"
    elif effective.resolution_status == "error":
        status = "error"
    elif effective.resolution_status == "unresolved":
        status = "unresolved"
    else:
        status = effective.resolution_status  # resolved | empty
    return EnvVariable(
        name=name, effective=effective, candidates=cands, status=status,  # type: ignore[arg-type]
        is_sensitive=any(c.is_sensitive for c in cands),
    )


def resolve_invocation(fs: SourceFS, spec: InvocationSpec) -> ResolvedInvocation:
    return ComposeResolver(fs, spec).resolve()


def compose_config_command(spec: InvocationSpec) -> list[str]:
    """Build the equivalent ``docker compose ... config`` argv (never run with a shell)."""
    argv = ["docker", "compose"]
    if spec.project_directory is not None:
        argv += ["--project-directory", spec.project_directory or "."]
    if spec.project_name:
        argv += ["--project-name", spec.project_name]
    for f in spec.env_files or []:
        argv += ["--env-file", f]
    for p in spec.profiles:
        argv += ["--profile", p]
    for f in spec.compose_files:
        argv += ["-f", f]
    argv.append("config")
    return argv

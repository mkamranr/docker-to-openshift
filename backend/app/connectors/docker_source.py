"""Read-only Docker source connector (spec §7.2, §7A).

Only this fixed set of operations exists; every argument is validated:

* ``docker version``                      — connectivity / daemon check
* ``docker ps [-a] --no-trunc --quiet``   — list container IDs
* ``docker inspect <container ids>``      — container metadata
* ``docker image inspect <image ids>``    — image metadata
* ``realpath -e -- <path>`` + ``head -c <N> -- <path>`` — read a file under an
  administrator-approved root (symlinks resolved and re-checked)
* ``docker compose version --short``      — Compose CLI availability
* ``docker compose --project-name … --project-directory … -f … [--env-file …] [--profile …]
  config --format json`` — normalised configuration for the cross-check (spec §5.4). Only reads
  files; every path is resolved and checked against the approved roots first. Its output contains
  plaintext values and is returned in memory only.

Nothing here can stop, start, modify or export a workload. Image export is a
separate, approval-gated operation (Phase 4).
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from typing import Any, Protocol

from app.core.redaction import MASK, is_sensitive_value, redact_url_credentials

from .ssh import CommandResult

CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
INSPECT_CHUNK = 50
PROJECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# Matches both `WARN[0000] The "X" variable is not set` and logfmt `msg="The \"X\" variable is not set`.
_UNSET_VAR_RE = re.compile(r'The \\?"?([A-Za-z_][A-Za-z0-9_]*)\\?"? variable is not set')
_COMPOSE_MISSING = ("'compose' is not a docker command", "unknown command", "unknown shorthand flag",
                    "unknown flag: --format", "is not a docker command")


class CommandRunner(Protocol):
    def run(self, argv: list[str], timeout: float = 120.0) -> CommandResult: ...


class SourceError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class FileRead:
    requested_path: str
    real_path: str | None
    status: str  # ok | not_found | permission_denied | outside_roots | too_large | invalid_path | error
    data: bytes | None = None
    message: str | None = None


def normalize_roots(roots: list[str]) -> list[str]:
    out = []
    for r in roots:
        if not r.startswith("/") or "\x00" in r or "\n" in r:
            raise ValueError(f"allowed root must be an absolute path: {r!r}")
        out.append(posixpath.normpath(r))
    return out


def within_roots(path: str, roots: list[str]) -> bool:
    p = posixpath.normpath(path)
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)


def _stderr_text(r: CommandResult) -> str:
    return redact_url_credentials(r.stderr.decode("utf-8", "replace").strip())[:500]


def _safe_text(text: str) -> str:
    """Redact anything value-like from CLI diagnostics (Compose errors can echo configuration)."""
    words = redact_url_credentials(text).split(" ")
    return " ".join(MASK if is_sensitive_value(w.strip("'\",;:()[]{}")) else w for w in words)[:500]


@dataclass
class ComposeConfigResult:
    """Parsed `docker compose config` output. Contains plaintext values: compare in memory, never persist."""

    config: dict[str, Any]
    compose_version: str | None
    unset_variables: list[str]
    resolved_paths: dict[str, str]


class DockerSourceConnector:
    def __init__(self, runner: CommandRunner, allowed_roots: list[str], *, use_sudo: bool = False,
                 max_file_bytes: int = 1024 * 1024, command_timeout: float = 120.0):
        self.runner = runner
        self.allowed_roots = normalize_roots(allowed_roots)
        self.use_sudo = use_sudo
        self.max_file_bytes = max_file_bytes
        self.command_timeout = command_timeout

    def _argv(self, *args: str) -> list[str]:
        return (["sudo", "-n"] if self.use_sudo else []) + list(args)

    def _docker(self, *args: str) -> CommandResult:
        r = self.runner.run(self._argv("docker", *args), timeout=self.command_timeout)
        if r.exit_code != 0:
            err = _stderr_text(r)
            low = err.lower()
            if "cannot connect to the docker daemon" in low or "is the docker daemon running" in low:
                raise SourceError("docker_unavailable", "Docker daemon is not reachable on the source host")
            if "a password is required" in low or "not allowed to execute" in low:
                raise SourceError("sudo_not_permitted", "sudo rules do not permit the required docker command")
            if "permission denied" in low:
                raise SourceError("docker_permission_denied", "account lacks permission to use Docker")
            if r.exit_code == 127 or "command not found" in low:
                raise SourceError("docker_not_installed", "docker CLI not found on the source host")
            raise SourceError("command_failed", f"docker {args[0]} failed: {err}")
        return r

    def _json(self, r: CommandResult) -> Any:
        try:
            return json.loads(r.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise SourceError("invalid_output", "unexpected (non-JSON) output from docker") from exc

    # ------------------------------------------------------------- operations
    def docker_version(self) -> dict[str, Any]:
        data = self._json(self._docker("version", "--format", "{{json .}}"))
        return data if isinstance(data, dict) else {}

    def list_container_ids(self, include_stopped: bool = False) -> list[str]:
        args = ["ps", "--no-trunc", "--quiet"] + (["--all"] if include_stopped else [])
        out = self._docker(*args).stdout.decode("utf-8", "replace").split()
        bad = [x for x in out if not CONTAINER_ID_RE.match(x)]
        if bad:
            raise SourceError("invalid_output", "docker ps returned unexpected identifiers")
        return out

    def inspect_containers(self, ids: list[str]) -> list[dict[str, Any]]:
        for i in ids:
            if not CONTAINER_ID_RE.match(i):
                raise ValueError(f"invalid container id {i!r}")
        result: list[dict[str, Any]] = []
        for start in range(0, len(ids), INSPECT_CHUNK):
            chunk = ids[start:start + INSPECT_CHUNK]
            data = self._json(self._docker("inspect", "--type", "container", *chunk))
            if not isinstance(data, list):
                raise SourceError("invalid_output", "docker inspect did not return a list")
            result.extend(data)
        return result

    def inspect_images(self, ids: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
        """Return (inspect results, ids that could not be inspected, e.g. removed images)."""
        for i in ids:
            if not IMAGE_ID_RE.match(i):
                raise ValueError(f"invalid image id {i!r}")
        found: list[dict[str, Any]] = []
        missing: list[str] = []
        for image_id in ids:
            try:
                data = self._json(self._docker("image", "inspect", image_id))
                found.extend(data if isinstance(data, list) else [])
            except SourceError as exc:
                if exc.code == "command_failed":
                    missing.append(image_id)
                else:
                    raise
        return found, missing

    def read_file(self, path: str) -> FileRead:
        if not path.startswith("/") or any(c in path for c in "\x00\n\r") or len(path) > 4096:
            return FileRead(path, None, "invalid_path", message="path must be absolute and well-formed")
        norm = posixpath.normpath(path)
        if not within_roots(norm, self.allowed_roots):
            return FileRead(path, None, "outside_roots", message="path is outside the approved roots")
        r = self.runner.run(self._argv("realpath", "-e", "--", norm), timeout=self.command_timeout)
        if r.exit_code != 0:
            return self._file_error(path, None, r)
        real = r.stdout.decode("utf-8", "replace").strip()
        if not real.startswith("/") or not within_roots(real, self.allowed_roots):
            return FileRead(path, real, "outside_roots",
                            message="path resolves (via symlink) outside the approved roots")
        r = self.runner.run(self._argv("head", "-c", str(self.max_file_bytes + 1), "--", real),
                            timeout=self.command_timeout)
        if r.exit_code != 0:
            return self._file_error(path, real, r)
        if len(r.stdout) > self.max_file_bytes:
            return FileRead(path, real, "too_large", message=f"file exceeds {self.max_file_bytes} bytes")
        return FileRead(path, real, "ok", data=r.stdout)

    @staticmethod
    def _file_error(path: str, real: str | None, r: CommandResult) -> FileRead:
        err = _stderr_text(r)
        low = err.lower()
        if "no such file" in low:
            return FileRead(path, real, "not_found", message="file does not exist")
        if "permission denied" in low:
            return FileRead(path, real, "permission_denied", message="permission denied")
        if "is a directory" in low:
            return FileRead(path, real, "invalid_path", message="path is a directory")
        return FileRead(path, real, "error", message=err or f"exit code {r.exit_code}")

    # ------------------------------------------------------------ compose CLI
    def _resolve_path(self, path: str, what: str) -> str:
        if not path.startswith("/") or any(c in path for c in "\x00\n\r") or len(path) > 4096:
            raise SourceError("invalid_path", f"{what} must be an absolute path on the source host: {path!r}")
        norm = posixpath.normpath(path)
        if not within_roots(norm, self.allowed_roots):
            raise SourceError("outside_roots", f"{what} {norm} is outside the approved roots")
        r = self.runner.run(self._argv("realpath", "-e", "--", norm), timeout=self.command_timeout)
        if r.exit_code != 0:
            raise SourceError("not_found", f"{what} {norm} does not exist or is not accessible")
        real = r.stdout.decode("utf-8", "replace").strip()
        if not real.startswith("/") or not within_roots(real, self.allowed_roots):
            raise SourceError("outside_roots", f"{what} {norm} resolves outside the approved roots")
        return real

    def compose_version(self) -> str | None:
        r = self.runner.run(self._argv("docker", "compose", "version", "--short"), timeout=self.command_timeout)
        if r.exit_code != 0:
            return None
        v = r.stdout.decode("utf-8", "replace").strip()
        return v[:100] if re.match(r"^v?\d+\.\d+[\w.+-]*$", v) else None

    def compose_config(self, *, project_name: str, project_directory: str, files: list[str],
                       env_files: list[str] | None, profiles: list[str]) -> ComposeConfigResult:
        if not PROJECT_NAME_RE.match(project_name or ""):
            raise SourceError("invalid_argument", "invalid Compose project name")
        if not files:
            raise SourceError("invalid_argument", "at least one Compose file is required")
        for p in profiles:
            if not PROFILE_RE.match(p):
                raise SourceError("invalid_argument", f"invalid profile name {p!r}")
        version = self.compose_version()
        if version is None:
            raise SourceError("compose_unavailable", "the Docker Compose v2 CLI (`docker compose`) is not available "
                                                     "on the source host")
        resolved: dict[str, str] = {project_directory: self._resolve_path(project_directory, "project directory")}
        argv = ["docker", "compose", "--project-name", project_name, "--project-directory", resolved[project_directory]]
        for f in files:
            resolved[f] = self._resolve_path(f, "Compose file")
            argv += ["-f", resolved[f]]
        for e in env_files or []:
            resolved[e] = self._resolve_path(e, "env file")
            argv += ["--env-file", resolved[e]]
        for p in profiles:
            argv += ["--profile", p]
        argv += ["config", "--format", "json"]
        r = self.runner.run(self._argv(*argv), timeout=self.command_timeout)
        err = r.stderr.decode("utf-8", "replace")
        if r.exit_code != 0:
            low = err.lower()
            if any(m in low for m in _COMPOSE_MISSING):
                raise SourceError("compose_unavailable", "the Compose CLI on the source host does not support "
                                                         "`config --format json`")
            if "cannot connect to the docker daemon" in low:
                raise SourceError("docker_unavailable", "Docker daemon is not reachable on the source host")
            if "a password is required" in low or "not allowed to execute" in low:
                raise SourceError("sudo_not_permitted", "sudo rules do not permit the required docker command")
            raise SourceError("compose_config_failed", f"docker compose config failed: {_safe_text(err.strip())}")
        try:
            data = json.loads(r.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise SourceError("invalid_output", "unexpected (non-JSON) output from docker compose config") from exc
        if not isinstance(data, dict) or not isinstance(data.get("services", {}), dict):
            raise SourceError("invalid_output", "docker compose config output has no services mapping")
        unset = sorted(set(_UNSET_VAR_RE.findall(err)))
        return ComposeConfigResult(config=data, compose_version=version, unset_variables=unset, resolved_paths=resolved)

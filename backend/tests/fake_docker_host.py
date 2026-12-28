"""Test doubles: a simulated Docker host and a real (in-process) SSH server.

The fake host answers only the allowlisted read-only commands issued by
``DockerSourceConnector``; anything else returns "command not found" and is
recorded, so tests can assert no unexpected (e.g. mutating) command was sent.
These are TEST MOCKS — never used by production code.
"""

from __future__ import annotations

import io
import json
import shlex
import socket
import threading
import time
from copy import deepcopy
from typing import Any

import paramiko

from app.connectors.ssh import CommandResult

from .conftest import load_fixture_dir

WORKDIR = "/srv/demo"
LABEL_FILES = ",".join(f"{WORKDIR}/{f}" for f in
                       ("docker-compose.yml", "docker-compose.database.yml", "docker-compose.override.yml"))


def _cid(n: int) -> str:
    return f"{n:x}" * 64


def _img(n: int) -> str:
    return "sha256:" + f"{n:x}" * 64


def _container(n: int, name: str, image_ref: str, image_n: int, *, project: str | None = None,
               service: str | None = None, state: str = "running", env: list[str] | None = None,
               config_files: str | None = LABEL_FILES, working_dir: str | None = WORKDIR) -> dict[str, Any]:
    labels: dict[str, str] = {}
    if project:
        labels["com.docker.compose.project"] = project
        labels["com.docker.compose.service"] = service or ""
        if working_dir:
            labels["com.docker.compose.project.working_dir"] = working_dir
        if config_files:
            labels["com.docker.compose.project.config_files"] = config_files
    return {
        "Id": _cid(n), "Name": f"/{name}", "Image": _img(image_n), "Created": "2026-11-01T00:00:00Z",
        "State": {"Status": state, "StartedAt": "2026-11-01T00:00:01Z"},
        "Config": {"Image": image_ref, "Env": env or [], "Labels": labels, "Cmd": ["run"]},
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "PortBindings": {}},
        "Mounts": [], "NetworkSettings": {"Networks": {f"{project or 'bridge'}_default": {"Aliases": [service or name]}}},
    }


def _image(n: int, tags: list[str]) -> dict[str, Any]:
    return {"Id": _img(n), "RepoTags": tags,
            "RepoDigests": [t.rsplit(":", 1)[0] + "@sha256:" + f"{n:x}" * 64 for t in tags],
            "Os": "linux", "Architecture": "amd64", "Size": 1000 * n,
            "Config": {"User": "", "Env": ["SECRET_IN_IMAGE=x"]}}


class FakeDockerHost:
    def __init__(self) -> None:
        self.daemon_up = True
        self.commands: list[list[str]] = []
        self.containers = [
            _container(1, "demo-api-1", "registry.internal:5000/demo-api:1.4.2", 1, project="demo", service="api",
                       env=["APP_PORT=8080", "API_SECRET_KEY=runtime-secret-value"]),
            # Runtime image differs from the Compose-declared demo-worker:2.0.1
            _container(2, "demo-worker-1", "demo-worker:2.0.0", 2, project="demo", service="worker"),
            _container(3, "demo-db-1", "postgres:15.4", 3, project="demo", service="db"),
            _container(4, "standalone-cache", "redis:7", 4),
            _container(5, "other-web-1", "nginx:1.25", 5, project="other", service="web",
                       working_dir="/srv/other", config_files="/srv/other/compose.yml"),
            _container(6, "demo-migrate-1", "registry.internal:5000/demo-api:1.4.2", 1, project="demo",
                       service="migrate", state="exited"),
        ]
        self.images = {i["Id"]: i for i in [
            _image(1, ["registry.internal:5000/demo-api:1.4.2"]),
            _image(2, ["demo-worker:2.0.0"]),
            _image(3, ["postgres:15.4"]),
            _image(4, ["redis:7"]),
            _image(5, ["nginx:1.25"]),
        ]}
        self.files: dict[str, bytes] = {f"{WORKDIR}/{k}": v for k, v in load_fixture_dir("demo-project").items()}
        self.files["/etc/shadow"] = b"root:secret"
        self.symlinks: dict[str, str] = {f"{WORKDIR}/escape.env": "/etc/shadow"}
        self.unreadable: set[str] = set()
        # `docker compose` simulation: output is set by tests (None => CLI not installed).
        self.compose_version: str | None = "2.27.0"
        self.compose_config: dict[str, Any] | None = None
        self.compose_stderr = b""
        self.compose_exit = 0
        self.directories: set[str] = {WORKDIR}

    def handle(self, argv: list[str]) -> CommandResult:
        self.commands.append(list(argv))
        if argv[:2] == ["sudo", "-n"]:
            argv = argv[2:]
        if not argv:
            return CommandResult(127, b"", b"empty command")
        if argv[0] == "docker":
            return self._docker(argv[1:])
        if argv[0] == "realpath" and argv[1:3] == ["-e", "--"]:
            path = argv[3]
            real = self.symlinks.get(path, path)
            if real in self.files or real in self.unreadable or real in self.directories:
                return CommandResult(0, real.encode() + b"\n", b"")
            return CommandResult(1, b"", f"realpath: {path}: No such file or directory\n".encode())
        if argv[0] == "head" and len(argv) == 5 and argv[1] == "-c" and argv[3] == "--":
            path = argv[4]
            if path in self.unreadable:
                return CommandResult(1, b"", f"head: cannot open '{path}' for reading: Permission denied\n".encode())
            if path not in self.files:
                return CommandResult(1, b"", f"head: cannot open '{path}' for reading: No such file or directory\n".encode())
            return CommandResult(0, self.files[path][: int(argv[2])], b"")
        return CommandResult(127, b"", f"sh: {argv[0]}: command not found\n".encode())

    def _docker(self, a: list[str]) -> CommandResult:
        if not self.daemon_up:
            return CommandResult(1, b"", b"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. "
                                         b"Is the docker daemon running?\n")
        if a[:1] == ["compose"]:
            return self._compose(a[1:])
        if a == ["version", "--format", "{{json .}}"]:
            return CommandResult(0, json.dumps({"Client": {"Version": "26.1.0"},
                                                "Server": {"Version": "26.1.0"}}).encode(), b"")
        if a and a[0] == "ps":
            include_all = "--all" in a
            ids = [c["Id"] for c in self.containers if include_all or c["State"]["Status"] == "running"]
            return CommandResult(0, ("\n".join(ids) + "\n").encode(), b"")
        if a[:3] == ["inspect", "--type", "container"]:
            by_id = {c["Id"]: c for c in self.containers}
            if any(w not in by_id for w in a[3:]):
                return CommandResult(1, b"[]", b"Error: No such container\n")
            return CommandResult(0, json.dumps([deepcopy(by_id[w]) for w in a[3:]]).encode(), b"")
        if a[:2] == ["image", "inspect"] and len(a) == 3:
            img = self.images.get(a[2])
            if img is None:
                return CommandResult(1, b"[]", f"Error: No such image: {a[2]}\n".encode())
            return CommandResult(0, json.dumps([img]).encode(), b"")
        return CommandResult(1, b"", b"unsupported docker command in fake host\n")

    def _compose(self, a: list[str]) -> CommandResult:
        if self.compose_version is None:
            return CommandResult(1, b"", b"docker: 'compose' is not a docker command.\n")
        if a == ["version", "--short"]:
            return CommandResult(0, self.compose_version.encode() + b"\n", b"")
        if a[-3:] == ["config", "--format", "json"]:
            if self.compose_exit:
                return CommandResult(self.compose_exit, b"", self.compose_stderr)
            return CommandResult(0, json.dumps(self.compose_config or {"services": {}}).encode(), self.compose_stderr)
        return CommandResult(1, b"", b"unsupported compose command in fake host\n")

    def mutating_commands(self) -> list[list[str]]:
        """Commands outside the read-only allowlist (should always be empty)."""
        out = []
        for argv in self.commands:
            a = argv[2:] if argv[:2] == ["sudo", "-n"] else argv
            if a[0] == "docker":
                if a[1] not in {"version", "ps", "inspect", "image", "compose"} or (a[1] == "image" and a[2] != "inspect"):
                    out.append(argv)
                elif a[1] == "compose" and a[-3:] != ["config", "--format", "json"] and a[2:] != ["version", "--short"]:
                    out.append(argv)
            elif a[0] not in ("realpath", "head"):
                out.append(argv)
        return out


class FakeRunner:
    def __init__(self, host: FakeDockerHost):
        self.host = host

    def run(self, argv: list[str], timeout: float = 120.0) -> CommandResult:
        return self.host.handle(argv)


# ---------------------------------------------------------------- SSH server
class _ServerIface(paramiko.ServerInterface):
    def __init__(self, host: FakeDockerHost, username: str, authorized: paramiko.PKey):
        self.host, self.username, self.authorized = host, username, authorized

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str) -> str:
        return "publickey"

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        if username == self.username and key.asbytes() == self.authorized.asbytes():
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        argv = shlex.split(command.decode())  # what a POSIX shell would pass to exec

        def respond() -> None:
            # Like a real sshd, reply to the exec request before streaming output.
            # paramiko sends the reply after this method returns, so wait briefly.
            time.sleep(0.05)
            result = self.host.handle(argv)
            if result.stdout:
                channel.sendall(result.stdout)
            if result.stderr:
                channel.sendall_stderr(result.stderr)
            channel.send_exit_status(result.exit_code)
            channel.close()

        threading.Thread(target=respond, daemon=True).start()
        return True


class SSHTestServer:
    """Minimal SSH server on 127.0.0.1 backed by a FakeDockerHost."""

    def __init__(self, host: FakeDockerHost, username: str = "migrator"):
        self.docker = host
        self.username = username
        self.host_key = paramiko.ECDSAKey.generate()
        self.client_key = paramiko.ECDSAKey.generate()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(20)
        self.port = self._sock.getsockname()[1]
        self._transports: list[paramiko.Transport] = []
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def client_key_pem(self, key: paramiko.PKey | None = None) -> str:
        buf = io.StringIO()
        (key or self.client_key).write_private_key(buf)
        return buf.getvalue()

    def _accept(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            t = paramiko.Transport(conn)
            t.add_server_key(self.host_key)
            try:
                t.start_server(server=_ServerIface(self.docker, self.username, self.client_key))
            except (paramiko.SSHException, EOFError, OSError):
                continue
            self._transports.append(t)

    def close(self) -> None:
        self._stop = True
        self._sock.close()
        for t in self._transports:
            t.close()

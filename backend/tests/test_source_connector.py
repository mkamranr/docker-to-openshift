"""Source connector tests (spec §24.1): real SSH transport against an in-process server."""

from __future__ import annotations

import paramiko
import pytest

from app.connectors.docker_source import DockerSourceConnector, SourceError, within_roots
from app.connectors.ssh import (
    HostKeyMismatch,
    HostKeyNotRegistered,
    SSHAuthError,
    SSHConnectError,
    SSHRunner,
    key_fingerprint,
    load_private_key,
    scan_host_key,
)

from .fake_docker_host import FakeDockerHost, FakeRunner, SSHTestServer


@pytest.fixture
def host():
    return FakeDockerHost()


@pytest.fixture
def server(host):
    srv = SSHTestServer(host)
    yield srv
    srv.close()


def runner_for(server: SSHTestServer, *, fingerprint: str | None = "auto", key=None, user="migrator") -> SSHRunner:
    fp = key_fingerprint(server.host_key) if fingerprint == "auto" else fingerprint
    return SSHRunner("127.0.0.1", server.port, user, key or server.client_key, fp, connect_timeout=5)


# ------------------------------------------------------------------ SSH layer
def test_ssh_success_and_quoting(server):
    with runner_for(server) as r:
        result = r.run(["docker", "version", "--format", "{{json .}}"])
    assert result.exit_code == 0 and b"26.1.0" in result.stdout
    # The argument containing braces/spaces arrived intact as a single argv element.
    assert server.docker.commands[-1] == ["docker", "version", "--format", "{{json .}}"]


def test_shell_metacharacters_are_not_interpreted(server):
    with runner_for(server) as r:
        r.run(["head", "-c", "10", "--", "/srv/demo/x; rm -rf /"])
    assert server.docker.commands[-1][-1] == "/srv/demo/x; rm -rf /"


def test_host_key_mismatch_rejected(server):
    other = key_fingerprint(paramiko.ECDSAKey.generate())
    with pytest.raises(HostKeyMismatch) as exc:
        runner_for(server, fingerprint=other).connect()
    assert exc.value.presented == key_fingerprint(server.host_key)
    assert server.docker.commands == []  # nothing executed


def test_unregistered_host_key_rejected(server):
    with pytest.raises(HostKeyNotRegistered):
        runner_for(server, fingerprint=None).connect()


def test_wrong_client_key_rejected(server):
    with pytest.raises(SSHAuthError):
        runner_for(server, key=paramiko.ECDSAKey.generate()).connect()


def test_connection_refused():
    s = SSHRunner("127.0.0.1", 1, "u", paramiko.ECDSAKey.generate(), "SHA256:" + "A" * 43, connect_timeout=2)
    with pytest.raises(SSHConnectError):
        s.connect()


def test_scan_host_key(server):
    key_type, fp = scan_host_key("127.0.0.1", server.port, 5)
    assert fp == key_fingerprint(server.host_key) and "ecdsa" in key_type


def test_private_key_loading(server):
    assert load_private_key(server.client_key_pem()).asbytes() == server.client_key.asbytes()
    with pytest.raises(ValueError):
        load_private_key("-----BEGIN NONSENSE-----\nabc\n-----END NONSENSE-----\n")


# --------------------------------------------------------------- connector layer
def connector(host: FakeDockerHost, **kw) -> DockerSourceConnector:
    return DockerSourceConnector(FakeRunner(host), ["/srv/demo", "/srv/other"], **kw)


def test_running_and_stopped_discovery(host):
    c = connector(host)
    running = c.list_container_ids()
    everything = c.list_container_ids(include_stopped=True)
    assert len(running) == 5 and len(everything) == 6
    data = c.inspect_containers(everything)
    assert {d["Name"] for d in data} >= {"/demo-api-1", "/demo-migrate-1"}
    assert host.mutating_commands() == []


def test_docker_daemon_unavailable(host):
    host.daemon_up = False
    with pytest.raises(SourceError) as exc:
        connector(host).list_container_ids()
    assert exc.value.code == "docker_unavailable"


def test_sudo_prefix(host):
    connector(host, use_sudo=True).docker_version()
    assert host.commands[-1][:3] == ["sudo", "-n", "docker"]


def test_missing_images_reported_not_fatal(host):
    images, missing = connector(host).inspect_images(["sha256:" + "f" * 64, "sha256:" + "1" * 64])
    assert missing == ["sha256:" + "f" * 64] and images[0]["RepoTags"]


def test_invalid_identifiers_rejected(host):
    with pytest.raises(ValueError):
        connector(host).inspect_containers(["abc; rm -rf /"])
    with pytest.raises(ValueError):
        connector(host).inspect_images(["redis:7"])


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/srv/demo/api/.env", "ok"),
        ("/srv/demo/missing.yml", "not_found"),
        ("/etc/shadow", "outside_roots"),
        ("/srv/demo/../../etc/shadow", "outside_roots"),
        ("/srv/demo/escape.env", "outside_roots"),  # symlink escaping the root
        ("relative/path", "invalid_path"),
        ("/srv/demo/a\nb", "invalid_path"),
        ("/srv/demoX/file", "outside_roots"),  # prefix trick
    ],
)
def test_file_access_restrictions(host, path, status):
    result = connector(host).read_file(path)
    assert result.status == status
    if status != "ok":
        assert result.data is None
    assert not any(cmd[-1] == "/etc/shadow" and cmd[0] == "head" for cmd in host.commands)


def test_permission_denied_and_size_limit(host):
    host.unreadable.add("/srv/demo/secret.env")
    assert connector(host).read_file("/srv/demo/secret.env").status == "permission_denied"
    assert connector(host, max_file_bytes=10).read_file("/srv/demo/docker-compose.yml").status == "too_large"


def test_within_roots():
    assert within_roots("/srv/demo/a", ["/srv/demo"])
    assert not within_roots("/srv/demo2/a", ["/srv/demo"])
    assert not within_roots("/srv/demo/../x", ["/srv/demo"])


def test_full_connector_over_real_ssh(server):
    with runner_for(server) as r:
        c = DockerSourceConnector(r, ["/srv/demo"])
        ids = c.list_container_ids()
        assert len(c.inspect_containers(ids)) == 5
        assert c.read_file("/srv/demo/worker/.env").data.startswith(b"DATABASE_HOST=worker-db.internal")
    assert server.docker.mutating_commands() == []


@pytest.mark.parametrize("kind", ["rsa", "ecdsa", "ed25519"])
def test_load_private_key_formats_and_diagnostics(kind):
    """OpenSSH, traditional PEM and PKCS#8 (converted in memory) load; errors are actionable and key-free."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    key = {"rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
           "ecdsa": lambda: ec.generate_private_key(ec.SECP256R1()),
           "ed25519": ed25519.Ed25519PrivateKey.generate}[kind]()
    formats = [ser.PrivateFormat.OpenSSH, ser.PrivateFormat.PKCS8]
    if kind != "ed25519":
        formats.append(ser.PrivateFormat.TraditionalOpenSSL)
    for fmt in formats:
        plain = key.private_bytes(ser.Encoding.PEM, fmt, ser.NoEncryption()).decode()
        assert load_private_key(plain.replace("\n", "\r\n")).get_name()  # CRLF from Windows clipboards
        enc = key.private_bytes(ser.Encoding.PEM, fmt, ser.BestAvailableEncryption(b"pass-1234")).decode()
        assert load_private_key(enc, "pass-1234").get_name()
        with pytest.raises(ValueError) as wrong:
            load_private_key(enc, "nope")
        assert "PRIVATE KEY" not in str(wrong.value)
    for text, hint in (("PuTTY-User-Key-File-3: ssh-ed25519\n", "puttygen"), ("ssh-ed25519 AAAA me@host", "public key"),
                       ("-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----", "DSA")):
        with pytest.raises(ValueError, match=hint):
            load_private_key(text)

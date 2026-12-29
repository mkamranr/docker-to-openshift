"""One-command server enrollment over a real SSH connection to a simulated Docker host.

The script itself runs on the server; here the test plays the script's part (install the key,
report host keys) and everything on the platform side is real: token handling, host-key
verification against the reported keys, SSH with the generated key, and registration.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import uuid
from datetime import datetime, timedelta, timezone

import paramiko
import pytest
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.entities import ServerEnrollment

from .fake_docker_host import FakeDockerHost, SSHTestServer
from .test_api import ADMIN_PW, client, login, make_user  # noqa: F401  (client fixture)

URL = "http://cmp.example.com:8080"


@pytest.fixture
def ssh_server():
    srv = SSHTestServer(FakeDockerHost(), username="cmp-discovery")
    yield srv
    srv.close()


@pytest.fixture
def admin(client):  # noqa: F811
    return login(client, "admin", ADMIN_PW)


def create(client, admin, **overrides):  # noqa: F811
    body = {"name": "docker02", "platform_url": URL, "allowed_roots": ["/srv/demo"], "host": "127.0.0.1"}
    body.update(overrides)
    r = client.post("/api/v1/source-servers/enrollments", headers=admin, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def token_of(enrollment: dict) -> str:
    return enrollment["commands"]["script_url"].split("/enroll/")[1].split("/")[0]


def install_platform_key(ssh_server: SSHTestServer, enrollment_id: str) -> None:
    """What the script does on the server: authorize the platform's public key."""
    with Session(get_engine()) as db:
        blob = db.get(ServerEnrollment, uuid.UUID(enrollment_id)).public_key.split()[1]
    ssh_server.client_key = paramiko.Ed25519Key(data=base64.b64decode(blob))


def report(ssh_server: SSHTestServer, host_key: paramiko.PKey | None = None) -> dict:
    key = host_key or ssh_server.host_key
    return {"host_keys": [f"{key.get_name()} {key.get_base64()}"], "ssh_port": ssh_server.port,
            "hostname": "docker02.example.com", "docker_version": "26.1.4"}


def test_one_command_enrollment_registers_a_verified_server(client, admin, ssh_server):  # noqa: F811
    e = create(client, admin)
    assert e["status"] == "pending" and e["username"] == "cmp-discovery"
    assert e["commands"]["curl"].startswith(f"curl -sSL {URL}/api/v1/enroll/")
    assert e["commands"]["curl"].endswith("| sudo bash")
    token = token_of(e)

    # The script is served without a session and embeds the key, token, roots and callback.
    s = client.get(f"/api/v1/enroll/{token}/script")
    assert s.status_code == 200 and s.text.startswith("#!/usr/bin/env bash")
    assert token in s.text and "/srv/demo" in s.text and "docker-to-openshift" in s.text
    assert "no-pty" in s.text and "PRIVATE KEY" not in s.text  # public key only

    install_platform_key(ssh_server, e["id"])
    r = client.post(f"/api/v1/enroll/{token}/complete", json=report(ssh_server))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "completed"
    server = r.json()["server"]
    assert server["host"] == "127.0.0.1" and server["port"] == ssh_server.port
    assert server["username"] == "cmp-discovery" and server["last_test_status"] == "ok"
    assert server["host_key_fingerprint"].startswith("SHA256:") and server["allowed_roots"] == ["/srv/demo"]

    st = client.get(f"/api/v1/source-servers/enrollments/{e['id']}", headers=admin).json()
    assert st["status"] == "completed" and st["server_id"] == server["id"]

    # The registered server works for discovery with the generated key.
    d = client.post(f"/api/v1/source-servers/{server['id']}/discover", headers=admin)
    assert d.status_code == 200, d.text

    # Single use: the script and the callback are gone.
    gone = client.get(f"/api/v1/enroll/{token}/script")
    assert gone.status_code == 404 and "expired enrollment" in gone.text and "exit 1" in gone.text
    assert client.post(f"/api/v1/enroll/{token}/complete", json=report(ssh_server)).status_code == 404


def test_wrong_host_key_is_rejected_and_nothing_registered(client, admin, ssh_server):  # noqa: F811
    e = create(client, admin)
    install_platform_key(ssh_server, e["id"])
    other = paramiko.ECDSAKey.generate()
    r = client.post(f"/api/v1/enroll/{token_of(e)}/complete", json=report(ssh_server, other))
    assert r.status_code == 422 and r.json()["error"]["code"] == "host_key_mismatch"
    assert client.get("/api/v1/source-servers", headers=admin).json() == []
    st = client.get(f"/api/v1/source-servers/enrollments/{e['id']}", headers=admin).json()
    assert st["status"] == "pending" and "host key" in st["message"]
    # Fixing the cause and running again works (the token is still valid).
    r = client.post(f"/api/v1/enroll/{token_of(e)}/complete", json=report(ssh_server))
    assert r.status_code == 200, r.text


def test_key_not_installed_fails_clearly(client, admin, ssh_server):  # noqa: F811
    e = create(client, admin)
    r = client.post(f"/api/v1/enroll/{token_of(e)}/complete", json=report(ssh_server))
    assert r.status_code == 502 and r.json()["error"]["code"] == "authentication_failed"
    assert "sshd" in r.json()["error"]["message"]  # actionable hint
    assert client.get("/api/v1/source-servers", headers=admin).json() == []


def test_expired_token_is_refused(client, admin, ssh_server):  # noqa: F811
    e = create(client, admin)
    with Session(get_engine()) as db:
        db.get(ServerEnrollment, uuid.UUID(e["id"])).expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    assert client.get(f"/api/v1/enroll/{token_of(e)}/script").status_code == 404
    assert client.get(f"/api/v1/source-servers/enrollments/{e['id']}", headers=admin).json()["status"] == "expired"


def test_enrollment_code_fallback(client, admin, ssh_server):  # noqa: F811
    e = create(client, admin, host=None)
    install_platform_key(ssh_server, e["id"])
    code = base64.b64encode(json.dumps({**report(ssh_server), "token": token_of(e)}).encode()).decode()
    # No address known yet: the admin is asked for it.
    r = client.post(f"/api/v1/source-servers/enrollments/{e['id']}/code", headers=admin, json={"code": code})
    assert r.status_code == 422 and r.json()["error"]["code"] == "address_required"
    r = client.post(f"/api/v1/source-servers/enrollments/{e['id']}/code", headers=admin,
                    json={"code": code, "host": "127.0.0.1"})
    assert r.status_code == 200, r.text
    assert r.json()["server"]["name"] == "docker02"


def test_rbac_validation_and_delete(client, admin, ssh_server):  # noqa: F811
    eng = make_user(client, admin, "engineer", "migration_engineer")
    body = {"name": "x", "platform_url": URL}
    assert client.post("/api/v1/source-servers/enrollments", headers=eng, json=body).status_code == 403
    for bad in ({"platform_url": "ftp://x"}, {"platform_url": "http://x/path"}, {"allowed_roots": ["/"]},
                {"restrict_from_ip": "not-an-ip"}, {"host": "bad host"}):
        r = client.post("/api/v1/source-servers/enrollments", headers=admin, json={**body, **bad})
        assert r.status_code == 422, bad
    assert client.get("/api/v1/enroll/not-a-token/script").status_code == 404

    e = create(client, admin, restrict_from_ip="10.0.0.5")
    assert "FROM_IP=10.0.0.5" in client.get(f"/api/v1/enroll/{token_of(e)}/script").text
    install_platform_key(ssh_server, e["id"])
    sid = client.post(f"/api/v1/enroll/{token_of(e)}/complete", json=report(ssh_server)).json()["server"]["id"]
    # Same name again is refused.
    r = client.post("/api/v1/source-servers/enrollments", headers=admin, json={**body, "name": "docker02"})
    assert r.status_code == 409
    assert client.delete(f"/api/v1/source-servers/{sid}", headers=eng).status_code == 403
    d = client.delete(f"/api/v1/source-servers/{sid}", headers=admin)
    assert d.status_code == 200 and "userdel" in d.json()["cleanup_command"]
    assert client.get("/api/v1/source-servers", headers=admin).json() == []


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_rendered_script_is_valid_bash(client, admin):  # noqa: F811
    e = create(client, admin, name="it's \"quoted\" $(x)", allowed_roots=["/srv/my apps", "/opt/x"])
    text = client.get(f"/api/v1/enroll/{token_of(e)}/script").text
    res = subprocess.run(["bash", "-n"], input=text.encode(), capture_output=True)
    assert res.returncode == 0, res.stderr.decode()

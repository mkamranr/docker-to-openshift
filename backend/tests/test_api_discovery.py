"""End-to-end discovery flow over a real SSH connection to a simulated Docker host (spec §30 steps 1-10).

The SSH transport, host-key verification, authentication, command quoting and
the whole API are real; only the Docker host behind sshd is simulated.
"""

from __future__ import annotations

import json

import paramiko
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.connectors.ssh import key_fingerprint
from app.database.session import get_engine

from .fake_docker_host import FakeDockerHost, SSHTestServer
from .test_api import ADMIN_PW, client, login, make_user  # noqa: F401  (client fixture)


@pytest.fixture
def ssh_server():
    srv = SSHTestServer(FakeDockerHost())
    yield srv
    srv.close()


@pytest.fixture
def env(client, ssh_server):  # noqa: F811
    admin = login(client, "admin", ADMIN_PW)
    eng = make_user(client, admin, "engineer", "migration_engineer")
    r = client.post("/api/v1/source-servers", headers=admin, json={
        "name": "docker01", "host": "127.0.0.1", "port": ssh_server.port, "username": "migrator",
        "private_key": ssh_server.client_key_pem(), "allowed_roots": ["/srv/demo"],
    })
    assert r.status_code == 201, r.text
    return {"client": client, "admin": admin, "eng": eng, "server": r.json(), "ssh": ssh_server}


def register_host_key(env) -> None:
    c, admin, sid = env["client"], env["admin"], env["server"]["id"]
    scan = c.post(f"/api/v1/source-servers/{sid}/host-key-scan", headers=admin).json()
    assert scan["presented_fingerprint"] == key_fingerprint(env["ssh"].host_key)
    assert scan["matches_registered"] is False
    r = c.patch(f"/api/v1/source-servers/{sid}", headers=admin,
                json={"host_key_fingerprint": scan["presented_fingerprint"]})
    assert r.status_code == 200


def test_end_to_end_discovery_grouping_and_compose(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    assert "private_key" not in json.dumps(env["server"]) and env["server"]["has_credential"]

    # 1. Without a registered host key nothing connects (no trust on first use).
    t = c.post(f"/api/v1/source-servers/{sid}/test", headers=eng).json()
    assert t["status"] == "failed" and t["code"] == "host_key_not_registered"
    register_host_key(env)
    assert c.post(f"/api/v1/source-servers/{sid}/test", headers=eng).json() == {
        "status": "ok", "docker_server_version": "26.1.0"}

    # 2. Discover running containers (default) and optionally stopped ones.
    assert c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng).json()["containers"] == 5
    d = c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng, json={"include_stopped": True}).json()
    assert d["containers"] == 6 and d["missing_images"] == []
    listing = c.get(f"/api/v1/source-servers/{sid}/containers?compose_project=demo", headers=eng).json()
    assert {x["name"] for x in listing} == {"demo-api-1", "demo-worker-1", "demo-db-1", "demo-migrate-1"}
    api_c = next(x for x in listing if x["name"] == "demo-api-1")
    assert api_c["compose_service"] == "api" and api_c["compose_working_dir"] == "/srv/demo"
    assert api_c["compose_config_files"][1] == "/srv/demo/docker-compose.database.yml"
    assert api_c["repo_digests"] and api_c["image_id"].startswith("sha256:")
    projects = {p["project"]: p for p in c.get(f"/api/v1/source-servers/{sid}/compose-projects", headers=eng).json()}
    assert projects["demo"]["services"] == ["api", "db", "migrate", "worker"]

    # 3. Select three containers forming one application.
    project = c.post("/api/v1/projects", headers=eng, json={"name": "Demo migration"}).json()
    pid = project["id"]
    chosen = [x["id"] for x in listing if x["name"] in ("demo-api-1", "demo-worker-1", "demo-db-1")]
    added = c.post(f"/api/v1/projects/{pid}/source-containers", headers=eng,
                   json={"source_server_id": sid, "container_ids": chosen}).json()
    # Same-project containers that were NOT selected are suggested, never auto-added.
    assert [s["name"] for s in added["related_suggestions"]] == ["demo-migrate-1"]
    project_ids = [x["id"] for x in added["containers"]]

    # Invalid namespace rejected; valid group created.
    assert c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng, json={
        "name": "demo", "container_ids": project_ids, "target_namespace": "Demo_Prod"}).status_code == 422
    g = c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng, json={
        "name": "demo", "container_ids": project_ids, "target_namespace": "demo-prod"}).json()
    assert g["compose_projects"] == ["demo"] and g["target_namespace"] == "demo-prod"

    # 4-8. Discover Compose files from labels, read them + env files, resolve.
    report = c.post(f"/api/v1/container-groups/{g['id']}/discover-compose", headers=eng).json()
    demo = report["projects"][0]
    assert demo["status"] == "complete", demo["problems"]
    read = {f["path"] for f in demo["files"] if f["status"] == "ok"}
    assert read == {"/srv/demo/docker-compose.yml", "/srv/demo/docker-compose.database.yml",
                    "/srv/demo/docker-compose.override.yml", "/srv/demo/.env", "/srv/demo/api/.env",
                    "/srv/demo/worker/.env", "/srv/demo/database/.env"}
    inv_id = demo["invocation_id"]
    view = c.get(f"/api/v1/compose-invocations/{inv_id}/environment?view=by_service", headers=eng).json()
    api_env = {r["variable_name"]: r for r in view["services"]["api"]}
    worker_env = {r["variable_name"]: r for r in view["services"]["worker"]}
    assert api_env["DATABASE_HOST"]["value"] == "db"
    assert worker_env["DATABASE_HOST"]["value"] == "worker-db.internal"
    assert worker_env["APP_PORT"]["source_file"] == "/srv/demo/docker-compose.yml"
    assert api_env["APP_MODE"]["source_file"] == "/srv/demo/api/.env"
    files = c.get(f"/api/v1/projects/{pid}/source-files", headers=eng).json()
    assert {f["origin"] for f in files} == {"source_server"}
    assert {f["path"]: f["role"] for f in files}["/srv/demo/worker/.env"] == "env"

    # 9-10. Compose-declared image vs runtime image.
    cmp = {r["service"]: r for r in report["image_comparison"]}
    assert cmp["api"]["status"] == "match"
    assert cmp["db"]["status"] == "match"
    assert cmp["worker"]["status"] == "mismatch_requires_confirmation"
    assert cmp["worker"]["declared_reference"] == "demo-worker:2.0.1"
    assert cmp["worker"]["runtime_reference"] == "demo-worker:2.0.0"
    assert c.get(f"/api/v1/container-groups/{g['id']}/image-comparison", headers=eng).json() == report["image_comparison"]

    # Read-only guarantee: only allowlisted inspection/read commands were executed.
    assert env["ssh"].docker.mutating_commands() == []

    # No runtime secret leaked into responses or the database.
    bodies = json.dumps([listing, added, report, view])
    assert "runtime-secret-value" not in bodies and "demo-fixture-not-a-real-secret" not in bodies
    with Session(get_engine()) as db:
        for table in ("containers", "environment_definitions", "adm_snapshots", "audit_logs", "source_servers"):
            dumped = repr(db.execute(text(f"SELECT * FROM {table}")).all())  # noqa: S608
            assert "runtime-secret-value" not in dumped and "BEGIN OPENSSH PRIVATE KEY" not in dumped
            assert "BEGIN EC PRIVATE KEY" not in dumped

    audit = {a["action"] for a in c.get(f"/api/v1/projects/{pid}/audit", headers=admin).json()["items"]}
    assert {"project.source_containers.add", "container_group.create", "container_group.discover_compose"} <= audit


def test_mixed_projects_require_confirmation(env):
    c, eng, sid = env["client"], env["eng"], env["server"]["id"]
    register_host_key(env)
    c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng)
    listing = c.get(f"/api/v1/source-servers/{sid}/containers", headers=eng).json()
    chosen = [x["id"] for x in listing if x["name"] in ("demo-api-1", "standalone-cache")]
    pid = c.post("/api/v1/projects", headers=eng, json={"name": "mixed"}).json()["id"]
    ids = [x["id"] for x in c.post(f"/api/v1/projects/{pid}/source-containers", headers=eng,
                                   json={"source_server_id": sid, "container_ids": chosen}).json()["containers"]]
    r = c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng, json={"name": "m", "container_ids": ids})
    assert r.status_code == 409 and r.json()["error"]["code"] == "mixed_compose_projects"
    r = c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng,
               json={"name": "m", "container_ids": ids, "confirm_mixed_projects": True})
    assert r.status_code == 201 and r.json()["mixed_projects_confirmed"] is True
    # Unlabelled container: reported, nothing fabricated.
    report = c.post(f"/api/v1/container-groups/{r.json()['id']}/discover-compose", headers=eng).json()
    assert report["unlabelled_containers"] == ["standalone-cache"]
    cmp = {x["container"]: x["status"] for x in report["image_comparison"]}
    assert cmp["standalone-cache"] == "no_compose_service"


def test_files_outside_allowed_roots_are_not_read(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    register_host_key(env)
    c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng)
    c.patch(f"/api/v1/source-servers/{sid}", headers=admin, json={"allowed_roots": ["/srv/other"]})
    listing = c.get(f"/api/v1/source-servers/{sid}/containers?compose_project=demo", headers=eng).json()
    pid = c.post("/api/v1/projects", headers=eng, json={"name": "roots"}).json()["id"]
    ids = [x["id"] for x in c.post(f"/api/v1/projects/{pid}/source-containers", headers=eng, json={
        "source_server_id": sid, "container_ids": [x["id"] for x in listing]}).json()["containers"]]
    g = c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng, json={"name": "g", "container_ids": ids}).json()
    report = c.post(f"/api/v1/container-groups/{g['id']}/discover-compose", headers=eng).json()
    demo = report["projects"][0]
    assert demo["status"] == "incomplete" and demo["invocation_id"] is None
    assert {p["code"] for p in demo["problems"]} >= {"file_outside_roots", "no_compose_files_readable"}
    assert not any(cmd[0] == "head" for cmd in env["ssh"].docker.commands)
    assert c.get(f"/api/v1/projects/{pid}/source-files", headers=eng).json() == []


def test_host_key_change_blocks_discovery(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    wrong = key_fingerprint(paramiko.ECDSAKey.generate())
    c.patch(f"/api/v1/source-servers/{sid}", headers=admin, json={"host_key_fingerprint": wrong})
    r = c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng)
    assert r.status_code == 502 and r.json()["error"]["code"] == "host_key_mismatch"
    assert env["ssh"].docker.commands == []


def test_docker_daemon_unavailable_reported(env):
    c, eng, sid = env["client"], env["eng"], env["server"]["id"]
    register_host_key(env)
    env["ssh"].docker.daemon_up = False
    t = c.post(f"/api/v1/source-servers/{sid}/test", headers=eng).json()
    assert t == {"status": "failed", "code": "docker_unavailable",
                 "message": "Docker daemon is not reachable on the source host"}
    assert c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng).status_code == 502


def test_source_server_rbac_and_validation(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    viewer = make_user(c, admin, "viewer", "viewer")
    assert c.post("/api/v1/source-servers", headers=eng, json={}).status_code in (403, 422)
    assert c.patch(f"/api/v1/source-servers/{sid}", headers=eng, json={"enabled": False}).status_code == 403
    assert c.post(f"/api/v1/source-servers/{sid}/discover", headers=viewer).status_code == 403
    bad = {"name": "x", "host": "h; rm", "username": "u", "private_key": "-----BEGIN X-----abcdefghijklmnop"}
    assert c.post("/api/v1/source-servers", headers=admin, json=bad).status_code == 422
    bad.update(host="10.0.0.1", allowed_roots=["/"])
    assert c.post("/api/v1/source-servers", headers=admin, json=bad).status_code == 422
    bad.update(allowed_roots=["/srv"])
    r = c.post("/api/v1/source-servers", headers=admin, json=bad)
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_private_key"
    c.patch(f"/api/v1/source-servers/{sid}", headers=admin, json={"enabled": False})
    assert c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng).status_code == 409

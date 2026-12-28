"""API integration tests (SQLite + TestClient) covering the Phase 1 acceptance flow (spec §29)."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.session import get_engine
from app.main import create_app

from .conftest import FIXTURES, load_fixture_dir

DEMO_FILES = ["docker-compose.yml", "docker-compose.database.yml", "docker-compose.override.yml"]
PLAINTEXT_SECRETS = ["demo-fixture-not-a-real-secret", "demo-fixture-pass", "demo-fixture-password", "demo-fixture-token"]
ADMIN_PW = "admin-password-123"


@pytest.fixture
def client(tmp_path: Path):
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        master_key=Fernet.generate_key().decode(),
        artifact_dir=tmp_path / "artifacts",
        bootstrap_admin_username="admin",
        bootstrap_admin_password=ADMIN_PW,
        login_max_failures=3,
        job_execution="eager",  # jobs run synchronously at submission in tests
    )
    app = create_app(settings, create_schema=True)
    with TestClient(app) as c:
        c.tmp_path = tmp_path  # type: ignore[attr-defined]
        yield c


def login(client: TestClient, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def make_user(client: TestClient, admin: dict, username: str, role: str) -> dict[str, str]:
    pw = f"{username}-password-123"
    r = client.post("/api/v1/admin/users", headers=admin,
                    json={"username": username, "password": pw, "role": role})
    assert r.status_code == 201, r.text
    return login(client, username, pw)


def upload_demo(client: TestClient, headers: dict, project_id: str) -> dict:
    files = load_fixture_dir("demo-project")
    multipart = [("files", (Path(p).name, data, "application/octet-stream")) for p, data in files.items()]
    form = {"paths": list(files), "accept_suggested_roles": "true"}
    r = client.post(f"/api/v1/projects/{project_id}/sources/upload", headers=headers, files=multipart, data=form)
    assert r.status_code == 201, r.text
    return r.json()


@pytest.fixture
def demo(client: TestClient):
    admin = login(client, "admin", ADMIN_PW)
    eng = make_user(client, admin, "engineer", "migration_engineer")
    project = client.post("/api/v1/projects", headers=eng, json={"name": "Demo"}).json()
    upload_demo(client, eng, project["id"])
    inv = client.post(f"/api/v1/projects/{project['id']}/compose-invocations", headers=eng,
                      json={"name": "default", "compose_files": DEMO_FILES}).json()
    resolved = client.post(f"/api/v1/compose-invocations/{inv['id']}/resolve", headers=eng)
    assert resolved.status_code == 200, resolved.text
    return {"admin": admin, "eng": eng, "project": project, "inv": inv, "resolved": resolved.json()}


def test_phase1_acceptance_flow(client, demo):
    eng, inv = demo["eng"], demo["inv"]
    res = demo["resolved"]
    assert res["version"] == 1 and res["project_name"] == "demo"
    assert res["services"] == ["api", "db", "worker"]
    assert "--env-file" not in inv["equivalent_command"] and inv["equivalent_command"][-1] == "config"

    view = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=by_service", headers=eng).json()
    api = {r["variable_name"]: r for r in view["services"]["api"]}
    worker = {r["variable_name"]: r for r in view["services"]["worker"]}
    assert api["DATABASE_HOST"]["value"] == "db" and worker["DATABASE_HOST"]["value"] == "worker-db.internal"
    assert api["APP_PORT"]["value"] == "8080" and worker["APP_PORT"]["value"] == "9090"
    assert api["API_SECRET_KEY"]["value"] == "********" and api["API_SECRET_KEY"]["is_sensitive"]
    assert api["DATABASE_HOST"]["source_file"] == "docker-compose.yml"
    assert api["APP_MODE"]["source_file"] == "api/.env" and api["APP_MODE"]["source_line"] == 3
    assert "REGISTRY" not in api  # interpolation-only variable not injected
    assert {r["variable_name"] for r in view["interpolation"]} >= {"REGISTRY", "API_TAG", "QUEUE_NAME"}

    dups = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=duplicates", headers=eng).json()
    assert dups["variables"]["DATABASE_HOST"]["classification"] == "informational"
    assert dups["variables"]["APP_PORT"]["distinct_values"] == 2

    unresolved = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=unresolved", headers=eng).json()
    assert [(r["service_name"], r["variable_name"]) for r in unresolved["variables"]] == [("worker", "FEATURE_FLAG")]

    overrides = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=overrides", headers=eng).json()
    ov = {(o["service_name"], o["variable_name"]): o for o in overrides["overrides"]}
    assert [d["source_file"] for d in ov[("api", "DATABASE_HOST")]["definitions"]] == ["api/.env", "docker-compose.yml"]
    loser, winner = ov[("api", "DATABASE_HOST")]["definitions"]
    assert loser["overridden_by_definition_id"] == winner["id"] and winner["is_effective"]

    sensitive = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=sensitive", headers=eng).json()
    assert {(r["service_name"], r["variable_name"]) for r in sensitive["variables"]} == {
        ("api", "API_SECRET_KEY"), ("api", "DATABASE_URL"), ("db", "POSTGRES_PASSWORD"), ("worker", "WORKER_TOKEN"),
    }

    mappings = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=target_mappings",
                          headers=eng).json()
    api_map = {m["variable_name"]: m for m in mappings["services"]["api"]}
    assert api_map["API_SECRET_KEY"]["default_resource"] == "api-secret"
    assert api_map["APP_MODE"]["default_resource"] == "api-config"  # per service, never shared by default

    model = client.get(f"/api/v1/compose-invocations/{inv['id']}/effective-model", headers=eng).json()
    assert model["adm"]["schema_version"] == "adm/v1"
    assert model["adm"]["services"]["api"]["image"]["declared_reference"] == "registry.internal:5000/demo-api:1.4.2"
    assert [f["path"] for f in model["adm"]["invocation"]["compose_files"]] == DEMO_FILES


def test_no_plaintext_secrets_in_responses_db_or_disk(client, demo):
    eng, inv, project = demo["eng"], demo["inv"], demo["project"]
    bodies = [json.dumps(demo["resolved"])]
    for view in ("by_service", "by_file", "duplicates", "overrides", "unresolved", "sensitive", "target_mappings"):
        bodies.append(client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view={view}", headers=eng).text)
    bodies.append(client.get(f"/api/v1/compose-invocations/{inv['id']}/effective-model", headers=eng).text)
    files = client.get(f"/api/v1/projects/{project['id']}/source-files", headers=eng).json()
    for f in files:
        bodies.append(client.get(f"/api/v1/source-files/{f['id']}/content", headers=eng).text)
    bodies.append(client.get(f"/api/v1/projects/{project['id']}/audit", headers=demo["admin"]).text)
    for body in bodies:
        for secret in PLAINTEXT_SECRETS:
            assert secret not in body

    with Session(get_engine()) as db:
        for table in ("environment_definitions", "adm_snapshots", "audit_logs", "compose_invocations", "services"):
            for row in db.execute(text(f"SELECT * FROM {table}")):  # noqa: S608 - fixed table names
                dumped = repr(tuple(row))
                for secret in PLAINTEXT_SECRETS:
                    assert secret not in dumped, f"plaintext secret found in {table}"

    for path in (client.tmp_path / "artifacts").rglob("*"):  # type: ignore[attr-defined]
        if path.is_file():
            data = path.read_bytes()
            assert all(s.encode() not in data for s in PLAINTEXT_SECRETS), "artifact stored unencrypted"


def test_secret_reclassification_and_target_overrides(client, demo):
    eng, inv = demo["eng"], demo["inv"]
    view = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=by_service", headers=eng).json()
    app_mode = next(r for r in view["services"]["api"] if r["variable_name"] == "APP_MODE")
    assert app_mode["value"] == "production"
    r = client.post(f"/api/v1/environment-definitions/{app_mode['id']}/classify-secret", headers=eng,
                    json={"is_sensitive": True, "reason": "treat mode as confidential"})
    assert r.status_code == 200 and r.json()["new_snapshot_version"] == 2
    view2 = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=by_service", headers=eng).json()
    api2 = {x["variable_name"]: x for x in view2["services"]["api"]}
    assert api2["APP_MODE"]["value"] == "********" and api2["APP_MODE"]["sensitivity_source"] == "user"
    assert {x["variable_name"]: x for x in view2["services"]["worker"]}["APP_MODE"]["value"] == "production"
    # Old snapshot scrubbed too.
    old = client.get(f"/api/v1/compose-invocations/{inv['id']}/effective-model?version=1", headers=eng).json()
    defs = old["adm"]["services"]["api"]["environment"]["APP_MODE"]["definitions"]
    assert all(d["resolved_value"] is None for d in defs)

    services = client.get(f"/api/v1/compose-invocations/{inv['id']}/services", headers=eng).json()
    api_id = next(s["id"] for s in services if s["name"] == "api")
    r = client.post(f"/api/v1/services/{api_id}/environment/overrides", headers=eng,
                    json={"variable_name": "API_SECRET_KEY", "target_kind": "existing_secret",
                          "reference_name": "api-credentials", "reference_key": "secret-key"})
    assert r.status_code == 201
    r = client.post(f"/api/v1/services/{api_id}/environment/overrides", headers=eng,
                    json={"variable_name": "DATABASE_HOST", "target_kind": "override", "value": "postgres.ns.svc"})
    assert r.status_code == 201
    m = client.get(f"/api/v1/compose-invocations/{inv['id']}/environment?view=target_mappings", headers=eng).json()
    api_map = {x["variable_name"]: x for x in m["services"]["api"]}
    assert api_map["API_SECRET_KEY"]["target_kind"] == "existing_secret"
    assert api_map["DATABASE_HOST"]["value"] == "postgres.ns.svc"
    # Source snapshot is not modified by target overrides.
    prov = client.get(f"/api/v1/services/{api_id}/environment/provenance", headers=eng).json()
    assert next(d for d in prov["variables"]["DATABASE_HOST"] if d["is_effective"])["value"] == "db"


def test_validate_and_approve_requires_review_acknowledgement(client, demo):
    admin, project = demo["admin"], demo["project"]
    reviewer = make_user(client, admin, "reviewer", "reviewer")
    client.post(f"/api/v1/projects/{project['id']}/members", headers=demo["eng"],
                json={"user_id": client.get("/api/v1/auth/me", headers=reviewer).json()["id"], "role": "reviewer"})
    v = client.post(f"/api/v1/projects/{project['id']}/environment/validate", headers=reviewer).json()
    assert v["valid"] is True
    assert any(f["code"] == "INTERP_UNSET" for f in v["invocations"][0]["review"])
    assert client.post(f"/api/v1/projects/{project['id']}/environment/approve", headers=reviewer,
                       json={}).status_code == 409
    r = client.post(f"/api/v1/projects/{project['id']}/environment/approve", headers=reviewer,
                    json={"acknowledge_findings": True, "reason": "FEATURE_FLAG intentionally unset"})
    assert r.status_code == 200
    # Engineers cannot approve.
    assert client.post(f"/api/v1/projects/{project['id']}/environment/approve", headers=demo["eng"],
                       json={"acknowledge_findings": True, "reason": "x"}).status_code == 403


def test_rbac_and_project_isolation(client, demo):
    admin, project = demo["admin"], demo["project"]
    viewer = make_user(client, admin, "viewer", "viewer")
    other = make_user(client, admin, "other", "migration_engineer")
    # Non-member cannot see the project (404, existence not disclosed).
    assert client.get(f"/api/v1/projects/{project['id']}", headers=other).status_code == 404
    assert client.get("/api/v1/projects", headers=other).json()["total"] == 0
    # Viewer lacks write permission regardless of membership.
    r = client.post(f"/api/v1/projects/{project['id']}/sources/upload", headers=viewer,
                    files=[("files", ("a.env", b"A=1", "text/plain"))])
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert client.get("/api/v1/admin/users", headers=demo["eng"]).status_code == 403
    assert client.get("/api/v1/projects").status_code == 401
    assert r.headers.get("X-Correlation-ID")


def test_login_rate_limiting(client):
    for _ in range(3):
        assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 429


def test_logout_revokes_session(client):
    h = login(client, "admin", ADMIN_PW)
    assert client.post("/api/v1/auth/logout", headers=h).status_code == 204
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_archive_upload_preserves_structure_and_versions(client, demo):
    eng, project = demo["eng"], demo["project"]
    files = load_fixture_dir("demo-project")
    files["worker/.env"] = files["worker/.env"] + b"NEW_VAR=1\n"
    archive = _zip({f"demo-project/{k}": v for k, v in files.items()})
    r = client.post(f"/api/v1/projects/{project['id']}/sources/upload", headers=eng,
                    files=[("files", ("demo.zip", archive, "application/zip"))])
    assert r.status_code == 201, r.text
    # New prefix -> new paths; nothing escaped root.
    assert all(f["path"].startswith("demo-project/") for f in r.json()["created"])
    # Re-upload a changed file at an existing path => new version, old retained.
    r = client.post(f"/api/v1/projects/{project['id']}/sources/upload", headers=eng,
                    files=[("files", ("x", files["worker/.env"], "text/plain"))], data={"paths": "worker/.env"})
    created = r.json()["created"]
    assert created[0]["version"] == 2 and created[0]["role"] == "env"
    hist = client.get(f"/api/v1/projects/{project['id']}/source-files?include_history=true", headers=eng).json()
    assert [f["version"] for f in hist if f["path"] == "worker/.env"] == [1, 2]
    # Resolving again picks the new version; previous snapshot remains unchanged.
    res = client.post(f"/api/v1/compose-invocations/{demo['inv']['id']}/resolve", headers=eng).json()
    assert res["version"] == 2
    view = client.get(f"/api/v1/compose-invocations/{demo['inv']['id']}/environment?view=by_service",
                      headers=eng).json()
    assert "NEW_VAR" in {r["variable_name"] for r in view["services"]["worker"]}
    old = client.get(f"/api/v1/compose-invocations/{demo['inv']['id']}/effective-model?version=1", headers=eng).json()
    assert "NEW_VAR" not in old["adm"]["services"]["worker"]["environment"]


@pytest.mark.parametrize("member", ["../evil.env", "/etc/passwd", "a/../../evil"])
def test_archive_path_traversal_rejected(client, demo, member):
    r = client.post(f"/api/v1/projects/{demo['project']['id']}/sources/upload", headers=demo["eng"],
                    files=[("files", ("x.zip", _zip({member: b"X=1"}), "application/zip"))])
    assert r.status_code == 400 and r.json()["error"]["code"] == "upload_rejected"


def test_tar_symlink_rejected(client, demo):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("link.env")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tf.addfile(info)
    r = client.post(f"/api/v1/projects/{demo['project']['id']}/sources/upload", headers=demo["eng"],
                    files=[("files", ("x.tar.gz", buf.getvalue(), "application/gzip"))])
    assert r.status_code == 400


def test_invocation_rejects_unknown_or_traversal_paths(client, demo):
    pid = demo["project"]["id"]
    r = client.post(f"/api/v1/projects/{pid}/compose-invocations", headers=demo["eng"],
                    json={"name": "x", "compose_files": ["missing.yml"]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unknown_files"
    r = client.post(f"/api/v1/projects/{pid}/compose-invocations", headers=demo["eng"],
                    json={"name": "x", "compose_files": ["../../x.yml"]})
    assert r.status_code == 422
    r = client.post(f"/api/v1/projects/{pid}/compose-invocations", headers=demo["eng"],
                    json={"name": "x", "compose_files": ["api/.env"]})
    assert r.status_code == 422 and r.json()["error"]["code"] == "not_compose"


def test_sensitive_invocation_override_is_stored_encrypted(client, demo):
    inv = demo["inv"]
    r = client.patch(f"/api/v1/compose-invocations/{inv['id']}", headers=demo["eng"],
                     json={"overrides": {"FEATURE_FLAG": {"value": "on"},
                                         "DEPLOY_TOKEN": {"value": "override-token-value"}}})
    assert r.status_code == 200
    assert r.json()["overrides"]["DEPLOY_TOKEN"]["value"] == "********"
    assert r.json()["overrides"]["FEATURE_FLAG"]["value"] == "on"
    res = client.post(f"/api/v1/compose-invocations/{inv['id']}/resolve", headers=demo["eng"]).json()
    assert not any(f["variable"] == "FEATURE_FLAG" for f in res["findings"])
    with Session(get_engine()) as db:
        dumped = repr(db.execute(text("SELECT overrides FROM compose_invocations")).all())
        assert "override-token-value" not in dumped


def test_inspect_import(client, demo):
    pid = demo["project"]["id"]
    data = (FIXTURES / "inspect" / "containers.json").read_bytes()
    r = client.post(f"/api/v1/projects/{pid}/inspect-import", headers=demo["eng"],
                    files=[("file", ("c.json", data, "application/json"))],
                    data={"kind": "container", "source_host": "docker01"})
    assert r.status_code == 201, r.text
    containers = client.get(f"/api/v1/projects/{pid}/containers", headers=demo["eng"]).json()
    api = next(c for c in containers if c["name"] == "demo-api-1")
    assert api["compose_service"] == "api"
    assert "runtime-fixture-secret" not in json.dumps(containers)
    r = client.post(f"/api/v1/projects/{pid}/inspect-import", headers=demo["eng"],
                    files=[("file", ("i.json", (FIXTURES / "inspect" / "images.json").read_bytes(), "application/json"))],
                    data={"kind": "image"})
    assert r.status_code == 201
    images = client.get(f"/api/v1/projects/{pid}/images", headers=demo["eng"]).json()
    assert images[0]["architecture"] == "amd64" and images[0]["repo_digests"]
    bad = client.post(f"/api/v1/projects/{pid}/inspect-import", headers=demo["eng"],
                      files=[("file", ("x.json", b"{\"not\": \"inspect\"}", "application/json"))], data={"kind": "container"})
    assert bad.status_code == 400


def test_audit_trail_records_actions(client, demo):
    audit = client.get(f"/api/v1/projects/{demo['project']['id']}/audit", headers=demo["admin"]).json()
    actions = {a["action"] for a in audit["items"]}
    assert {"project.create", "source.upload", "invocation.create", "invocation.resolve"} <= actions
    assert all(a["correlation_id"] for a in audit["items"])
    assert client.get(f"/api/v1/projects/{demo['project']['id']}/audit", headers=demo["eng"]).status_code == 403

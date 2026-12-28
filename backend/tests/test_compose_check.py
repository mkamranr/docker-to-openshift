"""`docker compose config` cross-check (spec §5.4) over a real SSH connection to the simulated host.

The Compose CLI output is simulated (TEST MOCK): tests build it from the platform's own resolution
plus fixture secrets, then introduce deliberate differences.
"""

from __future__ import annotations

import json

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database.session import get_engine

from .test_api import ADMIN_PW, client, login, make_user  # noqa: F401  (client fixture)
from .test_api_discovery import env, register_host_key, ssh_server  # noqa: F401  (fixtures)

# Plaintext fixture values the CLI would print; they must never be stored or returned.
SECRETS = {"API_SECRET_KEY": "demo-fixture-not-a-real-secret",
           "DATABASE_URL": "postgres://api:demo-fixture-pass@db:5432/api",
           "WORKER_TOKEN": "demo-fixture-token", "POSTGRES_PASSWORD": "demo-fixture-password"}
RUNTIME_ONLY_SECRET = "OTHER-runtime-pass-9f8e7d"


def _discovered_invocation(env) -> dict:  # noqa: F811
    c, eng, sid = env["client"], env["eng"], env["server"]["id"]
    register_host_key(env)
    job = c.post("/api/v1/jobs", headers=eng, json={"type": "source.discover",
                                                     "params": {"source_server_id": sid}}).json()
    assert job["status"] == "succeeded" and job["result"]["containers"] == 5, job
    listing = c.get(f"/api/v1/source-servers/{sid}/containers?compose_project=demo", headers=eng).json()
    pid = c.post("/api/v1/projects", headers=eng, json={"name": "Demo"}).json()["id"]
    chosen = [x["id"] for x in listing if x["name"] in ("demo-api-1", "demo-worker-1", "demo-db-1")]
    added = c.post(f"/api/v1/projects/{pid}/source-containers", headers=eng,
                   json={"source_server_id": sid, "container_ids": chosen}).json()
    g = c.post(f"/api/v1/projects/{pid}/container-groups", headers=eng,
               json={"name": "demo", "container_ids": [x["id"] for x in added["containers"]]}).json()
    job = c.post("/api/v1/jobs", headers=eng, json={"type": "group.discover_compose",
                                                     "params": {"group_id": g["id"]}}).json()
    assert job["status"] == "succeeded", job
    inv_id = job["result"]["projects"][0]["invocation_id"]
    inv = next(i for i in c.get(f"/api/v1/projects/{pid}/compose-invocations", headers=eng).json() if i["id"] == inv_id)
    assert inv["source_server_id"] == sid
    return {"project_id": pid, "invocation": inv}


def _cli_config(env, inv_id: str) -> dict:  # noqa: F811
    """What `docker compose config --format json` would print for the demo (built from the platform view)."""
    c, eng = env["client"], env["eng"]
    view = c.get(f"/api/v1/compose-invocations/{inv_id}/environment?view=by_service", headers=eng).json()
    envs = {svc: {r["variable_name"]: SECRETS.get(r["variable_name"], r["value"] if r["value"] is not None else "")
                  for r in rows if r["is_effective"]} for svc, rows in view["services"].items()}
    port = lambda n: {"mode": "ingress", "target": n, "published": str(n), "protocol": "tcp"}  # noqa: E731
    return {"name": "demo", "services": {
        "api": {"image": "registry.internal:5000/demo-api:1.4.2", "environment": envs["api"],
                "ports": [port(8080), port(8443)], "networks": {"default": None},
                "depends_on": {"db": {"condition": "service_started", "required": True}}},
        "worker": {"image": "demo-worker:2.0.1", "environment": envs["worker"],
                   "command": ["python", "worker.py", "--concurrency", "4"], "networks": {"default": None}},
        "db": {"image": "postgres:15.4", "environment": envs["db"], "networks": {"default": None},
               "volumes": [{"type": "volume", "source": "db-data", "target": "/var/lib/postgresql/data",
                            "volume": {}}]},
    }, "volumes": {"db-data": {"name": "demo_db-data"}}}


def _run_check(env, inv_id: str) -> dict:  # noqa: F811
    return env["client"].post("/api/v1/jobs", headers=env["eng"], json={
        "type": "compose.config_check", "params": {"invocation_id": inv_id}}).json()


def test_cross_check_reports_differences_without_storing_values(env):  # noqa: F811
    c, eng = env["client"], env["eng"]
    d = _discovered_invocation(env)
    inv_id = d["invocation"]["id"]
    host = env["ssh"].docker

    # Identical configuration -> match (FEATURE_FLAG unset in both: reported as partial).
    host.compose_config = _cli_config(env, inv_id)
    host.compose_stderr = b'time="..." level=warning msg="The \\"FEATURE_FLAG\\" variable is not set. ' \
                          b'Defaulting to a blank string."\n'
    job = _run_check(env, inv_id)
    assert job["status"] == "succeeded", job
    assert job["result"]["status"] == "partial", job["result"]
    assert job["result"]["unset_in_connector_environment"] == ["FEATURE_FLAG"]

    # Deliberate differences: a different image tag in the host shell, a different secret, an extra variable.
    cfg = _cli_config(env, inv_id)
    cfg["services"]["api"]["image"] = "registry.internal:5000/demo-api:1.4.3"
    cfg["services"]["api"]["environment"]["DATABASE_URL"] = f"postgres://api:{RUNTIME_ONLY_SECRET}@db:5432/api"
    cfg["services"]["worker"]["environment"]["EXTRA_DEBUG"] = "1"
    host.compose_config, host.compose_stderr = cfg, b""
    job = _run_check(env, inv_id)
    assert job["result"]["status"] == "differences" and job["result"]["differing_services"] == ["api", "worker"]

    checks = c.get(f"/api/v1/compose-invocations/{inv_id}/compose-config-checks", headers=eng).json()
    assert checks["available"] and len(checks["checks"]) == 2
    latest = checks["checks"][0]
    assert latest["compose_version"] == "2.27.0"
    services = {s["service"]: s for s in latest["report"]["services"]}
    assert services["db"]["status"] == "match"
    api = {r["attribute"]: r for r in services["api"]["differences"]}
    assert api["image"] == {"attribute": "image", "platform": "registry.internal:5000/demo-api:1.4.2",
                            "cli": "registry.internal:5000/demo-api:1.4.3", "status": "differs",
                            "sensitive": False, "note": None}
    assert api["environment.DATABASE_URL"]["status"] == "differs"
    assert api["environment.DATABASE_URL"]["platform"] == api["environment.DATABASE_URL"]["cli"] == "********"
    assert "environment.API_SECRET_KEY" in services["api"]["matching_attributes"]  # same secret, by fingerprint
    worker = {r["attribute"]: r for r in services["worker"]["differences"]}
    assert worker["environment.EXTRA_DEBUG"]["status"] == "cli_only"
    files = {f["path"] for f in latest["report"]["files"]}
    assert "/srv/demo/docker-compose.override.yml" in files and "/srv/demo" in files

    # Validation surfaces the difference as a (non-blocking) review item.
    val = c.post(f"/api/v1/projects/{d['project_id']}/environment/validate", headers=eng).json()
    review = [i for r in val["invocations"] for i in r["review"]]
    assert any(i["code"] == "COMPOSE_CONFIG_DIFFERS" and "api" in i["message"] for i in review)

    # Only read-only commands; compose invoked with the resolved, root-checked paths.
    assert host.mutating_commands() == []
    compose_calls = [a for a in host.commands if a[:2] == ["docker", "compose"] and a[-1] == "json"]
    assert compose_calls[-1][:6] == ["docker", "compose", "--project-name", "demo", "--project-directory", "/srv/demo"]

    # No plaintext value from the CLI output is persisted or returned.
    blob = json.dumps([checks, job, val])
    for secret in [*SECRETS.values(), RUNTIME_ONLY_SECRET]:
        assert secret not in blob
    with Session(get_engine()) as db:
        for table in ("compose_config_checks", "jobs", "job_events", "audit_logs"):
            dumped = repr(db.execute(text(f"SELECT * FROM {table}")).all())  # noqa: S608
            for secret in [*SECRETS.values(), RUNTIME_ONLY_SECRET]:
                assert secret not in dumped, (table, secret)


def test_cross_check_unavailable_and_failed(env):  # noqa: F811
    c, eng = env["client"], env["eng"]
    inv_id = _discovered_invocation(env)["invocation"]["id"]
    host = env["ssh"].docker

    host.compose_version = None  # no Compose v2 CLI on the host
    job = _run_check(env, inv_id)
    assert job["status"] == "succeeded" and job["result"]["status"] == "unavailable"

    host.compose_version = "2.27.0"
    host.compose_exit = 15
    host.compose_stderr = (b"services.api.environment.DATABASE_URL: invalid value "
                           b"postgres://api:sk_live_9aZ8bY7cX6dW5eV4fU3gT2hS@db/api\n")
    job = _run_check(env, inv_id)
    assert job["status"] == "failed" and job["error_code"] == "compose_config_failed"
    assert "sk_live" not in json.dumps(job) and "9aZ8bY7cX6" not in json.dumps(job)
    checks = c.get(f"/api/v1/compose-invocations/{inv_id}/compose-config-checks", headers=eng).json()["checks"]
    assert [x["status"] for x in checks] == ["failed", "unavailable"]
    assert "sk_live" not in json.dumps(checks)
    # The failed job can be retried once the host is fixed.
    host.compose_exit, host.compose_stderr = 0, b""
    host.compose_config = _cli_config(env, inv_id)
    retry = c.post(f"/api/v1/jobs/{job['id']}/retry", headers=eng).json()
    assert retry["status"] == "succeeded" and retry["retry_of"] == job["id"]


@pytest.mark.parametrize("path", ["/etc/compose.yml", "/srv/demo/escape.env"])
def test_connector_refuses_paths_outside_roots(ssh_server, path):  # noqa: F811
    from app.connectors.docker_source import DockerSourceConnector, SourceError

    class Runner:
        def run(self, argv, timeout=120.0):
            return ssh_server.docker.handle(argv)

    conn = DockerSourceConnector(Runner(), ["/srv/demo"])
    with pytest.raises(SourceError) as exc:
        conn.compose_config(project_name="demo", project_directory="/srv/demo",
                            files=["/srv/demo/docker-compose.yml"], env_files=[path], profiles=[])
    assert exc.value.code in ("outside_roots", "not_found")
    with pytest.raises(SourceError):
        conn.compose_config(project_name="demo; rm -rf /", project_directory="/srv/demo",
                            files=["/srv/demo/docker-compose.yml"], env_files=None, profiles=[])
    assert not any(a[-1] == "json" for a in ssh_server.docker.commands)

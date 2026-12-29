"""Home dashboard summary."""

from __future__ import annotations

from .test_api import client  # noqa: F401  (fixture)
from .test_api_discovery import env, ssh_server  # noqa: F401  (fixtures)
from .test_quick_migration import _discover


def test_dashboard_summarizes_servers_pipeline_and_activity(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    empty = c.get("/api/v1/dashboard", headers=eng).json()
    assert empty["stats"]["migrations"] == 0 and empty["stats"]["servers"] == 1
    assert empty["servers"][0]["health"] == "unknown"

    ids = _discover(env)
    d = c.get("/api/v1/dashboard", headers=eng).json()
    assert d["stats"]["discovered_containers"] == 5 and d["servers"][0]["containers"] == 5
    assert d["servers"][0]["health"] == "healthy" and d["stats"]["servers_healthy"] == 1
    assert d["pipeline"][0] == {"key": "discovered", "label": "Discovered", "count": 5}

    review = c.post("/api/v1/quick-migrations", headers=eng, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"]], "name": "shop",
        "target_namespace": "shop-prod"}).json()
    d = c.get("/api/v1/dashboard", headers=eng).json()
    assert d["stats"]["migrations"] == 1 and d["stats"]["ready"] == 0
    assert d["stats"]["blockers"] == review["blocking_findings"]
    assert {p["key"]: p["count"] for p in d["pipeline"]}["analyzed"] == 1
    assert d["recent_migrations"][0]["name"] == "shop"
    texts = [a["text"] for a in d["activity"]]
    assert "analyzed shop" in texts and "discovered containers on docker01" in texts

    g = c.post(f"/api/v1/quick-migrations/{review['migration']['id']}/generate", headers=admin, json={"accept_reason": "reviewed on the confirmation screen"})
    assert g.status_code == 200 and g.json()["state"] == "VALIDATED", g.text[:1500]
    d = c.get("/api/v1/dashboard", headers=admin).json()
    assert d["stats"]["ready"] == 1 and {p["key"]: p["count"] for p in d["pipeline"]}["validated"] == 1
    assert d["activity"][0]["text"] == "generated OpenShift manifests for shop"


def test_dashboard_hides_other_peoples_projects_and_servers(env):
    from .test_api import make_user
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    ids = _discover(env)
    c.post("/api/v1/quick-migrations", headers=eng, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"]], "name": "shop", "target_namespace": "shop"})
    viewer = make_user(c, admin, "viewer1", "viewer")
    d = c.get("/api/v1/dashboard", headers=viewer).json()
    assert d["stats"]["migrations"] == 0 and d["servers"] == [] and not d["can_see_servers"]
    assert d["activity"] == []
    assert c.get("/api/v1/dashboard").status_code == 401

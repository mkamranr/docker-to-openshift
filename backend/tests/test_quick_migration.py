"""Simple flow: pick discovered containers -> one namespace -> OpenShift YAML (runtime-origin model).

Uses the real SSH connector against the simulated Docker host, like test_api_discovery.
"""

from __future__ import annotations

import gzip
import json
import os

import yaml

from .test_api_discovery import env, register_host_key, ssh_server  # noqa: F401  (fixtures)
from .test_api import client  # noqa: F401  (fixture)

PLAINTEXT = "runtime-secret-value"  # API_SECRET_KEY on the fake host's demo-api-1 container


def _discover(env) -> dict[str, str]:
    c, eng, sid = env["client"], env["eng"], env["server"]["id"]
    register_host_key(env)
    assert c.post(f"/api/v1/source-servers/{sid}/discover", headers=eng).json()["containers"] == 5
    return {x["name"]: x["id"] for x in c.get(f"/api/v1/source-servers/{sid}/containers", headers=eng).json()}


def test_quick_migration_from_running_containers(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    ids = _discover(env)
    # Mixed: two containers of Compose project "demo" plus one container without Compose labels.
    chosen = [ids["demo-api-1"], ids["demo-db-1"], ids["standalone-cache"]]
    body = {"source_server_id": sid, "container_ids": chosen, "name": "shop", "target_namespace": "shop-prod"}

    assert c.post("/api/v1/quick-migrations", headers=eng, json={**body, "target_namespace": "Shop_Prod"}).status_code == 422
    r = c.post("/api/v1/quick-migrations", headers=eng, json=body)
    assert r.status_code == 201, r.text
    assert PLAINTEXT not in r.text
    review = r.json()
    mid = review["migration"]["id"]
    services = {s["name"]: s for s in review["services"]}
    # Compose service names are kept (in-cluster hostnames keep working); unlabelled -> container name.
    assert set(services) == {"api", "db", "standalone-cache"}
    api = services["api"]
    assert api["container"] == "demo-api-1" and api["image"] == "registry.internal:5000/demo-api:1.4.2"
    assert api["secret_vars"] == ["API_SECRET_KEY"] and "APP_PORT" in api["config_vars"]
    assert review["namespace"] == "shop-prod" and not review["plan_errors"]
    assert c.get(f"/api/v1/quick-migrations/{mid}", headers=eng).json()["services"] == review["services"]

    # Confirming is the environment approval: a migration engineer cannot do it.
    denied = c.post(f"/api/v1/quick-migrations/{mid}/generate", headers=eng, json={})
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "approval_required"
    if review["blocking_findings"]:
        need = c.post(f"/api/v1/quick-migrations/{mid}/generate", headers=admin, json={})
        assert need.status_code == 409 and need.json()["error"]["code"] == "findings_need_acceptance"

    g = c.post(f"/api/v1/quick-migrations/{mid}/generate", headers=admin,
               json={"accept_reason": "reviewed on the confirmation screen"})
    assert g.status_code == 200, g.text
    out = g.json()
    assert PLAINTEXT not in g.text
    assert out["state"] == "VALIDATED", out["validation"]["summary"]
    files = out["manifest_set"]["files"]
    assert "namespace: shop-prod" in "\n".join(files.values())
    if os.environ.get("CMP_DUMP_QUICK"):
        for p, v in sorted(files.items()):
            print(f"===== {p}\n{v}")
    # Default: numbered files in deployment order, one per manual step; empty steps are left out
    # (the simulated host's containers publish no ports and mount no volumes; see test_simple_layout.py).
    assert set(files) == {"openshift/01-namespace.yaml", "openshift/02-secret.yaml", "openshift/03-db.yaml",
                          "openshift/04-deployment.yaml", "migration-metadata.json"}
    assert files["openshift/01-namespace.yaml"].startswith("# Step 1 of 4: create the namespace")
    every = "\n".join(files.values())
    assert "&id00" not in every
    docs = [d for p, t in files.items() if p.endswith(".yaml") for d in yaml.safe_load_all(t) if d]
    kinds = sorted({d["kind"] for d in docs})
    assert kinds == ["Deployment", "Namespace", "Secret", "ServiceAccount"], kinds
    assert "ConfigMap" not in kinds and "StatefulSet" not in kinds
    db_file = {d["metadata"]["name"] for d in yaml.safe_load_all(files["openshift/03-db.yaml"]) if d}
    assert db_file == {"shop-db", "db", "standalone-cache"}  # data stores (postgres, redis) come first
    deps = {d["metadata"]["name"]: d for d in docs if d["kind"] == "Deployment"}
    assert set(deps) == {"api", "db", "standalone-cache"}
    api_c = deps["api"]["spec"]["template"]["spec"]["containers"][0]
    # Images point at the internal registry of the target namespace; nothing is rebuilt.
    assert api_c["image"] == "image-registry.openshift-image-registry.svc:5000/shop-prod/demo-api:1.4.2"
    assert "podman push $REG/shop-prod/demo-api:1.4.2" in files["openshift/01-namespace.yaml"]
    api_env = {e["name"]: e for e in api_c["env"]}
    assert api_env["APP_PORT"]["value"] == "8080"
    assert api_env["API_SECRET_KEY"]["valueFrom"]["secretKeyRef"] == {"name": "shop-env", "key": "API_SECRET_KEY"}
    # postgres starts as root: own ServiceAccount (anyuid) and a PGDATA subfolder on the fresh volume.
    db_pod = deps["db"]["spec"]["template"]["spec"]
    assert db_pod["serviceAccountName"] == "shop-db" and "securityContext" not in db_pod
    assert "oc adm policy add-scc-to-user anyuid -z shop-db -n shop-prod" in files["openshift/03-db.yaml"]
    secret = files["openshift/02-secret.yaml"]
    assert "API_SECRET_KEY" in secret and "__CMP_PLACEHOLDER__" in secret
    meta = json.loads(files["migration-metadata.json"])
    assert meta["layout"] == "steps" and meta["apply"] == ["openshift/03-db.yaml", "openshift/04-deployment.yaml"]
    assert out["validation"]["passed"]

    # The same objects are visible in the advanced view, and the package export works.
    m = c.get(f"/api/v1/migrations/{mid}", headers=admin).json()
    assert m["state"] == "VALIDATED" and m["target_namespace"] == "shop-prod"
    pkg = c.get(f"/api/v1/migrations/{mid}/package", headers=admin)
    assert pkg.status_code == 200 and PLAINTEXT.encode() not in gzip.decompress(pkg.content)

    # Secrets were re-encrypted into the new project's scope; the API never returns plaintext.
    env_view = c.get(f"/api/v1/compose-invocations/{m['invocation_id']}/environment?view=by_service", headers=admin)
    assert env_view.status_code == 200 and PLAINTEXT not in env_view.text
    key = {r["variable_name"]: r for r in env_view.json()["services"]["api"]}["API_SECRET_KEY"]
    assert key["is_sensitive"] and key["value"] == "********"


def test_admin_image_registry_setting_is_followed(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    assert c.get("/api/v1/settings", headers=eng).json()["image_registry"] == "internal"
    # Only an administrator may change it; the value is validated; the change is audited.
    assert c.patch("/api/v1/admin/settings", headers=eng, json={"image_registry": "x.local"}).status_code == 403
    assert c.patch("/api/v1/admin/settings", headers=admin, json={"image_registry": "not a registry"}).status_code == 422
    r = c.patch("/api/v1/admin/settings", headers=admin, json={"image_registry": "mirror.local:5000/{namespace}/"})
    assert r.status_code == 200 and r.json()["image_registry"] == "mirror.local:5000/{namespace}"
    assert c.get("/api/v1/settings", headers=eng).json()["pattern"] == "mirror.local:5000/{namespace}/<name>:<tag>"

    ids = _discover(env)
    # A registry sent by the client is ignored: the wizard follows the administrator's setting.
    review = c.post("/api/v1/quick-migrations", headers=eng, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"]], "name": "shop", "target_namespace": "shop-prod",
        "image_registry": "source"}).json()
    api = {s["name"]: s for s in review["services"]}["api"]
    assert api["target_image"] == "mirror.local:5000/shop-prod/demo-api:1.4.2"


def test_pvc_sizes_chosen_in_the_review_step(env):
    c, admin, sid = env["client"], env["admin"], env["server"]["id"]
    ids = _discover(env)
    review = c.post("/api/v1/quick-migrations", headers=admin, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"]], "name": "shop",
        "target_namespace": "shop-prod"}).json()
    mid = review["migration"]["id"]
    # (the simulated containers mount nothing: give the plan one volume, as a discovered named volume would)
    plan = c.get(f"/api/v1/migrations/{mid}/plan", headers=admin).json()["plan"]
    plan["services"]["api"]["storage"] = [{"mount_path": "/data", "source": "demo_data", "source_type": "volume",
                                          "kind": "pvc", "claim_name": "data", "size": "10Gi"}]
    assert c.put(f"/api/v1/migrations/{mid}/plan", headers=admin, json={"plan": plan}).status_code == 200
    gen = f"/api/v1/quick-migrations/{mid}/generate"
    reason = "reviewed"
    bad = c.post(gen, headers=admin, json={"accept_reason": reason, "sizes": {"data": "lots"}})
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_size"
    unknown = c.post(gen, headers=admin, json={"accept_reason": reason, "sizes": {"nope": "5Gi"}})
    assert unknown.status_code == 422 and unknown.json()["error"]["code"] == "unknown_claim"
    g = c.post(gen, headers=admin, json={"accept_reason": reason, "sizes": {"data": "25Gi"}})
    assert g.status_code == 200, g.text
    pvc = next(d for d in yaml.safe_load_all(g.json()["manifest_set"]["files"]["openshift/02-pvc.yaml"])
               if d and d["kind"] == "PersistentVolumeClaim")
    assert pvc["metadata"]["name"] == "data" and pvc["spec"]["resources"]["requests"]["storage"] == "25Gi"


def test_one_file_layout_can_be_chosen(env):
    c, admin, sid = env["client"], env["admin"], env["server"]["id"]
    ids = _discover(env)
    review = c.post("/api/v1/quick-migrations", headers=admin, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"]], "name": "shop",
        "target_namespace": "shop-prod"}).json()
    assert review["layout"] == "steps"
    mid = review["migration"]["id"]
    assert c.patch(f"/api/v1/quick-migrations/{mid}/target", headers=admin, json={"layout": "pile"}).status_code == 422
    r = c.patch(f"/api/v1/quick-migrations/{mid}/target", headers=admin, json={"layout": "single"})
    assert r.status_code == 200 and r.json()["layout"] == "single"
    g = c.post(f"/api/v1/quick-migrations/{mid}/generate", headers=admin, json={"accept_reason": "reviewed here"})
    assert g.status_code == 200, g.text
    files = g.json()["manifest_set"]["files"]
    assert set(files) == {"openshift/shop.yaml", "openshift/shop-secret.yaml", "migration-metadata.json"}
    assert g.json()["validation"]["passed"]


def test_quick_migration_rejects_unknown_containers(env):
    c, eng, sid = env["client"], env["eng"], env["server"]["id"]
    _discover(env)
    r = c.post("/api/v1/quick-migrations", headers=eng, json={
        "source_server_id": sid, "container_ids": ["00000000-0000-0000-0000-000000000001"], "name": "x",
        "target_namespace": "x"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unknown_containers"


def test_wizard_changes_target_settings_and_reports_compatibility(env):
    c, admin, eng, sid = env["client"], env["admin"], env["eng"], env["server"]["id"]
    ids = _discover(env)
    review = c.post("/api/v1/quick-migrations", headers=eng, json={
        "source_server_id": sid, "container_ids": [ids["demo-api-1"], ids["demo-db-1"]], "name": "shop",
        "target_namespace": "shop-prod"}).json()
    mid = review["migration"]["id"]
    comp = review["compatibility"]
    assert 0 <= comp["score"] <= 100 and comp["checks"] >= comp["passed"] > 0
    assert comp["blockers"] == review["blocking_findings"]

    url = f"/api/v1/quick-migrations/{mid}/target"
    assert c.patch(url, headers=eng, json={"external_access": "loadbalancer", "load_balancer_ip": "10.0.0.300"}).status_code == 422
    r = c.patch(url, headers=eng, json={"external_access": "loadbalancer", "load_balancer_ip": "10.0.0.50",
                                        "load_balancer_port": 8080})
    assert r.status_code == 200, r.text
    # (the simulated containers publish no ports, so no Service is exposed; the plan is rebuilt though)
    rev = r.json()["migration"]["plan_revision"]
    assert rev > review["migration"]["plan_revision"]
    r = c.patch(url, headers=eng, json={"external_access": "none"})
    assert r.json()["migration"]["plan_revision"] == rev + 1
    assert {s["access"] for s in r.json()["services"]} == {None}

    # After generating, the settings can still change (manifests then need regenerating); not once approved.
    g = c.post(f"/api/v1/quick-migrations/{mid}/generate", headers=admin, json={"accept_reason": "reviewed on the confirmation screen"})
    assert g.status_code == 200, g.text
    r = c.patch(url, headers=eng, json={"external_access": "route"})
    assert r.status_code == 200 and r.json()["migration"]["state"] in ("COMPATIBILITY_REVIEW", "PLAN_READY")

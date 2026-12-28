"""Phase 3: planner, deterministic renderer, plan validation, state machine and migration API."""

from __future__ import annotations

import json

import pytest
import yaml

from app.adm.builder import ADMBuilder
from app.compose.resolver import InvocationSpec, resolve_invocation
from app.migration import k8s
from app.migration import state as sm
from app.migration.plan import RegistryMapping, map_image, validate_plan
from app.migration.planner import build_plan
from app.migration.renderer import PLACEHOLDER, EnvEntry, render

from .conftest import make_fs
from .test_adm import KEY, MemorySink
from .test_analysis import HOSTILE
from .test_api import DEMO_FILES, PLAINTEXT_SECRETS, client, demo, login, make_user  # noqa: F401  (fixtures)


def _model(files: dict[str, str] | None = None, fs=None, compose_files=None):
    fs = fs or make_fs(files or {})
    spec = InvocationSpec(compose_files=compose_files or ["docker-compose.yml"])
    return ADMBuilder(MemorySink(), KEY).build(resolve_invocation(fs, spec), fs, spec)


def _notes(sp, field=None):
    return [n.message for n in sp.notes if field is None or n.field == field]


# ----------------------------------------------------------------- helpers
@pytest.mark.parametrize("raw,expected", [("512M", "512Mi"), ("1g", "1Gi"), ("1.5g", "1536Mi"), (1073741824, "1Gi"),
                                          ("100", "100"), ("12x", None), ("0", None)])
def test_memory_quantity(raw, expected):
    assert k8s.memory_quantity(raw) == expected


@pytest.mark.parametrize("raw,expected", [("0.5", "500m"), ("2", "2"), (1.25, "1250m"), ("abc", None), ("0", None)])
def test_cpu_quantity(raw, expected):
    assert k8s.cpu_quantity(raw) == expected


@pytest.mark.parametrize("raw,expected", [("30s", 30), ("1m30s", 90), ("500ms", 1), ("1h", 3600), ("10", None),
                                          ("5s junk", None), (None, None)])
def test_duration_seconds(raw, expected):
    assert k8s.duration_seconds(raw) == expected


def test_dns_label_and_image_mapping():
    assert k8s.dns_label("My_API--svc_") == "my-api-svc"
    maps = [RegistryMapping(source_prefix="registry.local", target_prefix="quay.internal/team"),
            RegistryMapping(source_prefix="registry.local/special", target_prefix="quay.internal/special"),
            RegistryMapping(source_prefix="docker.io/library", target_prefix="quay.internal/mirror")]
    assert map_image("registry.local/api:1.2", maps) == "quay.internal/team/api:1.2"
    assert map_image("registry.local/special/x@sha256:abc", maps) == "quay.internal/special/x@sha256:abc"
    assert map_image("registry.localhost/api:1", maps) == "registry.localhost/api:1"  # whole segments only
    assert map_image("postgres:16", maps) == "quay.internal/mirror/postgres:16"  # unqualified -> docker.io/library
    assert map_image("myorg/app:1", maps) == "myorg/app:1"


# ----------------------------------------------------------------- planner
def test_planner_on_hostile_compose_never_invents():
    plan = build_plan(_model(HOSTILE), namespace="team-a", app_name="legacy")
    app, db = plan.services["app"], plan.services["db"]
    assert validate_plan(plan)["errors"] == []

    # Database with persistent data -> StatefulSet proposal flagged for review; resources converted exactly.
    assert db.kind == "StatefulSet" and any("database image" in m for m in _notes(db, "kind"))
    assert (db.resources.cpu_limit, db.resources.memory_limit) == ("1", "512Mi")
    assert (db.resources.cpu_request, db.resources.memory_request) == ("500m", "256Mi")
    assert any("not translated into startup ordering" in m for m in _notes(db, "depends_on"))
    assert any("no longer shared" in m for m in _notes(db, "storage"))

    # App: no probe invented (healthcheck disabled), host paths not mounted, sizes are flagged placeholders.
    assert app.kind == "Deployment" and app.probes.readiness is None
    assert any("no usable healthcheck" in m for m in _notes(app, "probes"))
    by_mount = {st.mount_path: st for st in app.storage}
    assert by_mount["/var/run/docker.sock"].kind == "omit"
    assert by_mount["/etc/ssl/certs"].kind == "omit"
    assert by_mount["/data"].kind == "pvc" and by_mount["/data"].size == "1Gi"
    assert by_mount["/scratch"].kind == "emptyDir"
    assert any("ConfigMap/Secret is usually the better target" in m for m in _notes(app, "storage"))
    assert [(p.name, p.port) for p in app.ports] == [("tcp-80", 80)]
    assert app.route.enabled is False and any("published on the source host" in m for m in _notes(app, "route"))
    assert any("restricted-v2" in m for m in _notes(app, "security"))


def test_planner_on_demo_project(demo_fs):
    model = _model(fs=demo_fs, compose_files=DEMO_FILES)
    plan = build_plan(model, namespace="demo", mappings=[
        RegistryMapping(source_prefix="registry.internal:5000", target_prefix="image-registry.openshift:5000/demo")])
    api, worker, db = plan.services["api"], plan.services["worker"], plan.services["db"]
    assert plan.app_name == "demo"
    assert api.image == "image-registry.openshift:5000/demo/demo-api:1.4.2"
    assert api.source_image == "registry.internal:5000/demo-api:1.4.2"
    assert [p.port for p in api.ports] == [8080, 8443]
    assert worker.args == ["python", "worker.py", "--concurrency", "4"] and worker.command is None
    assert worker.ports == [] and db.kind == "StatefulSet"
    assert [st.claim_name for st in db.storage] == ["db-data"]
    assert validate_plan(plan) == {"errors": [], "warnings": []}


def test_healthcheck_maps_to_readiness_only():
    plan = build_plan(_model({"docker-compose.yml": """
        services:
          web:
            image: nginx:1.25
            healthcheck:
              test: ["CMD-SHELL", "wget -qO- http://localhost/ || exit 1"]
              interval: 15s
              timeout: 3s
              retries: 4
              start_period: 1m
    """}), namespace="ns")
    web = plan.services["web"]
    p = web.probes.readiness
    assert p is not None and p.type == "exec" and p.command == ["/bin/sh", "-c", "wget -qO- http://localhost/ || exit 1"]
    assert (p.period_seconds, p.timeout_seconds, p.failure_threshold, p.initial_delay_seconds) == (15, 3, 4, 60)
    assert p.evidence.startswith("Compose healthcheck") and web.probes.liveness is None


# ----------------------------------------------------------- plan validation
def test_validate_plan_errors():
    plan = build_plan(_model(HOSTILE), namespace="team-a", app_name="legacy")
    app = plan.services["app"]
    app.kind = "CronJob"
    app.route.enabled = True
    plan.services["db"].name = "app"
    next(st for st in app.storage if st.kind == "pvc").size = None
    plan.namespace = "Bad_NS"
    errors = {(e["service"], e["field"]) for e in validate_plan(plan)["errors"]}
    assert {(None, "namespace"), ("app", "schedule"), ("app", "route"), ("db", "name"), ("app", "storage")} <= errors


# ----------------------------------------------------------------- renderer
def _env():
    return {"app": [EnvEntry(name="UPSTREAM_URL", target="configmap", value="http://upstream:9000"),
                    EnvEntry(name="DB_PASSWORD", target="secret"),
                    EnvEntry(name="TLS_CA", target="existing_secret", reference_name="corp-ca", reference_key="ca"),
                    EnvEntry(name="MISSING", target="configmap", unresolved=True),
                    EnvEntry(name="DEBUG", target="omit", reason="not used in production")]}


def test_renderer_is_deterministic_and_secret_free():
    plan = build_plan(_model(HOSTILE), namespace="team-a", app_name="legacy")
    plan.services["app"].route.enabled = True
    a = render(plan, _env(), {"migration": {"id": "m1"}})
    b = render(plan, _env(), {"migration": {"id": "m1"}})
    assert a.digest == b.digest and a.files == b.files
    text = "\n".join(a.files.values())
    assert "s3cr3t-value" not in text and PLACEHOLDER in text

    docs = {p: list(yaml.safe_load_all(c)) for p, c in a.files.items() if p.endswith(".yaml")}
    assert all(docs.values())
    kust = docs["openshift/kustomization.yaml"][0]
    assert kust["namespace"] == "team-a" and kust["resources"] == sorted(kust["resources"])
    assert "namespace/namespace.yaml" not in kust["resources"]
    assert all(f"openshift/{r}" in a.files for r in kust["resources"])

    dep = docs["openshift/workloads/app-deployment.yaml"][0]
    pod = dep["spec"]["template"]["spec"]
    c = pod["containers"][0]
    assert dep["spec"]["strategy"] == {"type": "Recreate"}  # RWO PVC
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
    assert pod["securityContext"]["runAsNonRoot"] is True and "privileged" not in json.dumps(pod)
    assert {m["mountPath"] for m in c["volumeMounts"]} == {"/data", "/etc/app/app.conf", "/shared", "/scratch"}
    assert c["envFrom"] == [{"configMapRef": {"name": "app-config"}}, {"secretRef": {"name": "app-secret"}}]
    assert c["env"] == [{"name": "TLS_CA", "valueFrom": {"secretKeyRef": {"name": "corp-ca", "key": "ca"}}}]

    cm = docs["openshift/configuration/app-config.yaml"][0]
    assert cm["data"] == {"UPSTREAM_URL": "http://upstream:9000"}
    secret = docs["openshift/secret-templates/app-secret.yaml"][0]
    assert "secret-templates/app-secret.yaml" not in kust["resources"]
    assert secret["stringData"] == {"DB_PASSWORD": PLACEHOLDER}
    assert secret["metadata"]["annotations"]["migration.cmp.io/placeholder"] == "true"

    sts = docs["openshift/workloads/db-statefulset.yaml"][0]
    assert sts["spec"]["serviceName"] == "db-headless"
    assert [t["metadata"]["name"] for t in sts["spec"]["volumeClaimTemplates"]] == ["shared"]
    route = docs["openshift/networking/app-route.yaml"][0]
    assert route["spec"]["tls"]["termination"] == "edge" and route["spec"]["port"]["targetPort"] == "tcp-80"

    meta = json.loads(a.files["migration-metadata.json"])
    assert {w["code"] for w in meta["warnings"]} >= {"SECRET_PLACEHOLDER", "ENV_UNRESOLVED"}
    env_summary = {e["name"]: e for e in meta["environment"]["app"]}
    assert env_summary["MISSING"]["target"] == "omit" and "upstream:9000" not in json.dumps(env_summary)

    plan.services["app"].replicas = 2
    assert render(plan, _env(), {"migration": {"id": "m1"}}).digest != a.digest


def test_state_machine_rejects_illegal_transitions():
    class M:
        state, state_history, blocked_reason = "DRAFT", [], None

    m = M()
    with pytest.raises(sm.TransitionError):
        sm.transition(m, "APPROVED", actor="x", reason="skip ahead")
    sm.transition(m, "SOURCE_IMPORTED", actor="x", reason="ok")
    sm.transition(m, "CANCELLED", actor="x", reason="stop")
    assert m.state == "CANCELLED" and not sm.TRANSITIONS["CANCELLED"]
    assert [h["to"] for h in m.state_history] == ["SOURCE_IMPORTED", "CANCELLED"]


# ---------------------------------------------------------------------- API
def test_migration_lifecycle_api(client, demo):  # noqa: F811
    eng, admin, pid, inv = demo["eng"], demo["admin"], demo["project"]["id"], demo["inv"]
    api = "/api/v1"

    def state(mid):
        return client.get(f"{api}/migrations/{mid}", headers=eng).json()["state"]

    viewer = make_user(client, admin, "viewer2", "viewer")
    assert client.post(f"{api}/projects/{pid}/migrations", headers=viewer, json={
        "name": "x", "invocation_id": inv["id"], "target_namespace": "demo"}).status_code == 403
    assert client.post(f"{api}/projects/{pid}/migrations", headers=eng, json={
        "name": "x", "invocation_id": inv["id"], "target_namespace": "Bad_NS"}).status_code == 422

    r = client.post(f"{api}/projects/{pid}/migrations", headers=eng,
                    json={"name": "demo to OCP", "invocation_id": inv["id"], "target_namespace": "demo"})
    assert r.status_code == 201, r.text
    m = r.json()
    mid = m["id"]
    assert m["state"] == "SOURCE_IMPORTED" and m["snapshot_version"] == 1
    assert not next(g for g in m["gates"] if g["state"] == "SOURCE_ANALYZED")["ok"]
    assert client.post(f"{api}/migrations/{mid}/generate", headers=eng).status_code == 409

    # Analysis evidence -> SOURCE_ANALYZED -> CONFIGURATION_REVIEW (automatic); approval still missing.
    client.post(f"{api}/compose-invocations/{inv['id']}/analyze", headers=eng)
    assert client.post(f"{api}/migrations/{mid}/refresh", headers=eng).json()["state"] == "CONFIGURATION_REVIEW"

    reviewer = make_user(client, admin, "reviewer2", "reviewer")
    client.post(f"{api}/projects/{pid}/members", headers=eng,
                json={"user_id": client.get(f"{api}/auth/me", headers=reviewer).json()["id"], "role": "reviewer"})
    assert client.post(f"{api}/projects/{pid}/environment/approve", headers=reviewer,
                       json={"acknowledge_findings": True, "reason": "reviewed"}).status_code == 200
    assert client.post(f"{api}/migrations/{mid}/refresh", headers=eng).json()["state"] == "COMPATIBILITY_REVIEW"

    # Plan -> PLAN_READY (demo has no open critical/high findings).
    p = client.post(f"{api}/migrations/{mid}/plan", headers=eng, json={"registry_mappings": [
        {"source_prefix": "registry.internal:5000", "target_prefix": "quay.internal/demo"}]})
    assert p.status_code == 200, p.text
    assert p.json()["state"] == "PLAN_READY" and p.json()["validation"]["errors"] == []
    assert client.post(f"{api}/migrations/{mid}/plan", headers=eng, json={}).status_code == 409  # exists

    g1 = client.post(f"{api}/migrations/{mid}/generate", headers=eng).json()
    assert g1["created"] and g1["manifest_set"]["version"] == 1 and g1["state"] == "MANIFESTS_GENERATED"
    again = client.post(f"{api}/migrations/{mid}/generate", headers=eng).json()
    assert again["created"] is False and again["manifest_set"]["version"] == 1

    files = client.get(f"{api}/migrations/{mid}/manifests/1", headers=eng).json()["files"]
    blob = json.dumps(files)
    assert not [s for s in PLAINTEXT_SECRETS if s in blob]
    cm = yaml.safe_load(files["openshift/configuration/api-config.yaml"])
    assert cm["data"]["DATABASE_HOST"] == "db" and cm["data"]["APP_PORT"] == "8080" and cm["data"]["LOG_LEVEL"] == "debug"
    secret = yaml.safe_load(files["openshift/secret-templates/api-secret.yaml"])
    assert set(secret["stringData"]) == {"API_SECRET_KEY", "DATABASE_URL"}
    assert set(secret["stringData"].values()) == {PLACEHOLDER}
    dep = yaml.safe_load(files["openshift/workloads/api-deployment.yaml"])
    assert dep["spec"]["template"]["spec"]["containers"][0]["image"] == "quay.internal/demo/demo-api:1.4.2"
    meta = json.loads(files["migration-metadata.json"])
    assert meta["source"]["snapshot_version"] == 1 and meta["migration"]["plan_revision"] == 1
    assert any(w["code"] == "ENV_UNRESOLVED" and w["service"] == "worker" for w in meta["warnings"])
    worker_cm = yaml.safe_load(files["openshift/configuration/worker-config.yaml"])["data"]
    assert worker_cm["QUEUE_NAME"] == "jobs-default" and "FEATURE_FLAG" not in worker_cm  # pass-through kept

    # Edit the plan -> back through COMPATIBILITY_REVIEW to PLAN_READY; regenerate -> v2 with a diff.
    plan = client.get(f"{api}/migrations/{mid}/plan", headers=eng).json()["plan"]
    plan["services"]["api"]["replicas"] = 2
    up = client.put(f"{api}/migrations/{mid}/plan", headers=eng, json={"plan": plan})
    assert up.status_code == 200 and up.json()["state"] == "PLAN_READY" and up.json()["revision"] == 2
    assert client.get(f"{api}/migrations/{mid}", headers=eng).json()["manifests_current"] is False
    assert client.post(f"{api}/migrations/{mid}/generate", headers=eng).json()["manifest_set"]["version"] == 2
    diff = client.get(f"{api}/migrations/{mid}/manifests/2/diff?against=1", headers=eng).json()["files"]
    changed = {d["path"] for d in diff}
    assert "openshift/workloads/api-deployment.yaml" in changed and "-  replicas: 1" in json.dumps(diff)

    bad = dict(plan, services={k: v for k, v in plan["services"].items() if k != "db"})
    assert client.put(f"{api}/migrations/{mid}/plan", headers=eng, json={"plan": bad}).status_code == 422

    # A target override resets environment approval -> CONFIGURATION_REVIEW; generation is refused.
    services = client.get(f"{api}/compose-invocations/{inv['id']}/services", headers=eng).json()
    api_id = next(s["id"] for s in services if s["name"] == "api")
    client.post(f"{api}/services/{api_id}/environment/overrides", headers=eng,
                json={"variable_name": "LOG_LEVEL", "target_kind": "override", "value": "info"})
    r = client.post(f"{api}/migrations/{mid}/generate", headers=eng)
    assert r.status_code == 409 and state(mid) == "CONFIGURATION_REVIEW"
    client.post(f"{api}/projects/{pid}/environment/approve", headers=reviewer,
                json={"acknowledge_findings": True, "reason": "override reviewed"})
    assert client.post(f"{api}/migrations/{mid}/refresh", headers=eng).json()["state"] == "PLAN_READY"
    v3 = client.post(f"{api}/migrations/{mid}/generate", headers=eng).json()["manifest_set"]["version"]
    files3 = client.get(f"{api}/migrations/{mid}/manifests/{v3}", headers=eng).json()["files"]
    assert yaml.safe_load(files3["openshift/configuration/api-config.yaml"])["data"]["LOG_LEVEL"] == "info"

    # A newer snapshot blocks the migration until it is rebased.
    client.post(f"{api}/compose-invocations/{inv['id']}/resolve", headers=eng)
    blocked = client.post(f"{api}/migrations/{mid}/refresh", headers=eng).json()
    assert blocked["state"] == "BLOCKED" and "supersedes" in blocked["blocked_reason"]
    assert client.put(f"{api}/migrations/{mid}/plan", headers=eng, json={"plan": plan}).status_code == 409
    rb = client.post(f"{api}/migrations/{mid}/rebase", headers=eng).json()
    assert rb["snapshot_version"] == 2 and rb["state"] == "SOURCE_IMPORTED"  # analysis must run again

    assert client.post(f"{api}/migrations/{mid}/cancel", headers=viewer, json={"reason": "stop"}).status_code == 403
    c = client.post(f"{api}/migrations/{mid}/cancel", headers=eng, json={"reason": "superseded by a new plan"})
    assert c.json()["state"] == "CANCELLED"
    assert client.post(f"{api}/migrations/{mid}/cancel", headers=eng, json={"reason": "again"}).status_code == 409
    hist = [h["to"] for h in c.json()["state_history"]]
    assert hist[:4] == ["SOURCE_IMPORTED", "SOURCE_ANALYZED", "CONFIGURATION_REVIEW", "COMPATIBILITY_REVIEW"]
    assert hist[-3:] == ["BLOCKED", "SOURCE_IMPORTED", "CANCELLED"]

    assert client.get(f"{api}/migrations/{mid}/manifests", headers=viewer).status_code in (403, 404)  # not a member
    assert [x["version"] for x in client.get(f"{api}/migrations/{mid}/manifests", headers=eng).json()] == [3, 2, 1]
    audit = {a["action"] for a in client.get(f"{api}/projects/{pid}/audit", headers=admin).json()["items"]}
    assert {"migration.create", "migration.plan.generate", "migration.plan.update", "migration.generate",
            "migration.rebase", "migration.cancel"} <= audit

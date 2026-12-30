"""Single-file OpenShift layout of the simple "Migrate" flow, on containers shaped like a real Compose app
(postgres + a Python app with a read-only code bind mount, published port, healthchecks, .env secrets).

Reference: a hand-written OpenShift file for the same app (one webapp.yaml + a code-loader pod).
"""

from __future__ import annotations

import json

import yaml

from app.adm.runtime import parse_container_inspect, parse_image_inspect
from app.adm.runtime_model import SecretAccess, build_runtime_model
from app.migration.planner import build_plan
from app.migration.renderer import PLACEHOLDER, EnvEntry, render
from app.migration.validate import validate_manifests
from app.services.quick import simple_plan

KEY = b"k" * 32
DB_PW, SESSION, ADMIN_PW = "db-pw-Zq81", "session-secret-Hh22", "admin-pw-Uu33"
PG_IMAGE_ENV = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "GOSU_VERSION=1.17",
                "LANG=en_US.utf8", "PG_MAJOR=16", "PG_VERSION=16.4-1.pgdg120+1", "PGDATA=/var/lib/postgresql/data"]
APP_IMAGE_ENV = ["PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin", "PYTHONUNBUFFERED=1"]
APP_CMD = ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
SEC = 1_000_000_000


def _labels(service: str, depends_on: str = "") -> dict[str, str]:
    # Compose >= 2.20 records depends_on on every container ("" when there is none).
    return {"com.docker.compose.project": "logistics-inventory", "com.docker.compose.service": service,
            "com.docker.compose.project.working_dir": "/opt/webapp",
            "com.docker.compose.project.config_files": "/opt/webapp/compose.yaml",
            "com.docker.compose.depends_on": depends_on}


CONTAINERS = [
    {"Id": "a" * 64, "Name": "/webapp-db-1", "Image": "sha256:" + "1" * 64,
     "State": {"Status": "running"},
     "Config": {"Image": "postgres:16", "User": "", "Labels": _labels("db"),
                "Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["postgres"],
                "Env": ["POSTGRES_DB=inventory", "POSTGRES_USER=inventory", f"POSTGRES_PASSWORD={DB_PW}", *PG_IMAGE_ENV],
                "ExposedPorts": {"5432/tcp": {}},
                "Healthcheck": {"Test": ["CMD-SHELL", "pg_isready -U inventory -d inventory"],
                                "Interval": 5 * SEC, "Timeout": 5 * SEC, "Retries": 20}},
     "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "PortBindings": {}},
     "Mounts": [{"Type": "volume", "Name": "logistics-inventory_db-data", "Destination": "/var/lib/postgresql/data",
                 "RW": True}],
     "NetworkSettings": {"Networks": {"logistics-inventory_default": {"Aliases": ["db"]}}}},
    {"Id": "b" * 64, "Name": "/webapp-app-1", "Image": "sha256:" + "2" * 64,
     "State": {"Status": "running"},
     "Config": {"Image": "webapp-runtime:1", "User": "", "Labels": _labels("app", "db:service_healthy:false"),
                "Entrypoint": None, "Cmd": APP_CMD,
                "Env": [f"DATABASE_URL=postgresql+psycopg://inventory:{DB_PW}@db:5432/inventory",
                        f"SESSION_SECRET={SESSION}", f"ADMIN_PASSWORD={ADMIN_PW}", "DATA_DIR=/data",
                        "COOKIE_SECURE=0", "COMPARISON_CONTEXT_CHARS=60000", *APP_IMAGE_ENV],
                "ExposedPorts": {"8000/tcp": {}},
                "Healthcheck": {"Test": ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen("
                                         "'http://127.0.0.1:8000/health', timeout=4)"],
                                "Interval": 15 * SEC, "Timeout": 5 * SEC, "Retries": 5}},
     "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"},
                    "PortBindings": {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18520"}]}},
     "Mounts": [{"Type": "volume", "Name": "logistics-inventory_app-data", "Destination": "/data", "RW": True},
                {"Type": "bind", "Source": "/opt/webapp/app", "Destination": "/app/app", "RW": False}],
     "NetworkSettings": {"Networks": {"logistics-inventory_default": {"Aliases": ["app"]}}}},
]
IMAGES = [
    {"Id": "sha256:" + "1" * 64, "RepoTags": ["postgres:16"], "Architecture": "amd64",
     "Config": {"User": "", "Env": PG_IMAGE_ENV, "Entrypoint": ["docker-entrypoint.sh"], "Cmd": ["postgres"],
                "ExposedPorts": {"5432/tcp": {}}}},
    {"Id": "sha256:" + "2" * 64, "RepoTags": ["webapp-runtime:1"], "Architecture": "amd64",
     "Config": {"User": "", "Env": APP_IMAGE_ENV, "Cmd": APP_CMD, "ExposedPorts": {"8000/tcp": {}}}},
]


def _render(external_access: str = "loadbalancer", load_balancer_ip: str | None = None, load_balancer_port: int = 80,
            containers_raw: list[dict] | None = None, layout: str = "single"):
    store: dict[str, str] = {}

    def put(scope: str, value: str) -> str:
        store[scope] = value
        return f"ref:{scope}"

    obs = parse_container_inspect(containers_raw or CONTAINERS, fingerprint_key=KEY, secret_sink=put)
    images = {i.image_id: i for i in parse_image_inspect(IMAGES)}
    containers = []
    for o in obs:
        d = o.model_dump(mode="json")
        d["image"] = images[o.image_id].model_dump(mode="json")
        containers.append((o.name, d))
    model = build_runtime_model(containers, app_name="webapp", invocation_name="webapp", project_id=None,
                                secrets=SecretAccess(put, lambda ref: store[ref.removeprefix("ref:")]),
                                fingerprint_key=KEY)
    plan = simple_plan(build_plan(model, namespace="webapp", app_name="webapp"), model, image_registry="internal",
                       external_access=external_access, load_balancer_ip=load_balancer_ip,
                       load_balancer_port=load_balancer_port, layout=layout)
    env = {name: [EnvEntry(name=v.name, target="secret") if v.is_sensitive else
                  EnvEntry(name=v.name, target="configmap", value=v.definitions[0].resolved_value,
                           unresolved=v.definitions[0].resolved_value is None)
                  for v in svc.environment.values()] for name, svc in model.services.items()}
    return model, plan, render(plan, env, {})


def _docs(text: str) -> dict[tuple[str, str], dict]:
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(text) if d}


def test_webapp_like_containers_render_one_file_like_the_hand_written_one():
    model, plan, result = _render()
    files = result.files
    assert set(files) == {"openshift/webapp.yaml", "openshift/webapp-secret.yaml", "openshift/webapp-code-loader.yaml",
                          "migration-metadata.json"}
    every = "".join(files.values())
    for secret in (DB_PW, SESSION, ADMIN_PW):
        assert secret not in every

    main = files["openshift/webapp.yaml"]
    docs = _docs(main)
    assert set(docs) == {
        ("ServiceAccount", "webapp-db"),
        ("PersistentVolumeClaim", "db-data"), ("PersistentVolumeClaim", "app-data"),
        ("PersistentVolumeClaim", "app-code"),
        ("Deployment", "db"), ("Service", "db"), ("Deployment", "app"), ("Service", "app"),
    }
    # Image defaults (PG_VERSION, GOSU_VERSION, PATH, the image CMD/ENTRYPOINT) stay in the image.
    for noise in ("PG_VERSION", "GOSU_VERSION", "PYTHONUNBUFFERED", "LANG", "uvicorn", "docker-entrypoint.sh"):
        assert noise not in main, noise
    reg = "image-registry.openshift-image-registry.svc:5000/webapp/"

    db = docs[("Deployment", "db")]["spec"]
    assert db["strategy"] == {"type": "Recreate"}
    db_pod = db["template"]["spec"]
    assert db_pod["serviceAccountName"] == "webapp-db" and "securityContext" not in db_pod
    db_c = db_pod["containers"][0]
    assert db_c["image"] == reg + "postgres:16" and "command" not in db_c and "args" not in db_c
    db_env = {e["name"]: e for e in db_c["env"]}
    assert db_env["POSTGRES_DB"] == {"name": "POSTGRES_DB", "value": "inventory"}
    assert db_env["POSTGRES_PASSWORD"]["valueFrom"]["secretKeyRef"] == {"name": "webapp-env", "key": "POSTGRES_PASSWORD"}
    assert db_env["PGDATA"]["value"] == "/var/lib/postgresql/data/pgdata"
    pg_ready = ["/bin/sh", "-c", "pg_isready -U inventory -d inventory"]
    assert db_c["readinessProbe"] == {"exec": {"command": pg_ready}, "periodSeconds": 5, "timeoutSeconds": 5,
                                      "failureThreshold": 20}
    assert db_c["livenessProbe"] == {"exec": {"command": pg_ready}, "initialDelaySeconds": 60, "periodSeconds": 15,
                                     "timeoutSeconds": 5, "failureThreshold": 5}
    assert db_c["volumeMounts"] == [{"name": "db-data", "mountPath": "/var/lib/postgresql/data"}]
    assert "initContainers" not in db_pod
    # Sizes as in the hand-written file: data volumes 10Gi, the code volume 1Gi.
    sizes = {n: d["spec"]["resources"]["requests"]["storage"] for (k, n), d in docs.items()
             if k == "PersistentVolumeClaim"}
    assert sizes == {"db-data": "10Gi", "app-data": "10Gi", "app-code": "1Gi"}

    app_pod = docs[("Deployment", "app")]["spec"]["template"]["spec"]
    assert app_pod["securityContext"]["runAsNonRoot"] is True
    app_c = app_pod["containers"][0]
    assert app_c["image"] == reg + "webapp-runtime:1" and "args" not in app_c
    app_env = {e["name"]: e for e in app_c["env"]}
    assert app_env["DATA_DIR"]["value"] == "/data" and app_env["COOKIE_SECURE"]["value"] == "0"
    assert app_env["DATABASE_URL"]["valueFrom"]["secretKeyRef"]["key"] == "DATABASE_URL"
    assert {"name": "app-code", "mountPath": "/app/app", "readOnly": True} in app_c["volumeMounts"]
    # The python urllib healthcheck becomes an httpGet probe (no tool needed in the image) + liveness.
    assert app_c["readinessProbe"] == {"httpGet": {"path": "/health", "port": 8000}, "periodSeconds": 15,
                                       "timeoutSeconds": 5, "failureThreshold": 5}
    assert app_c["livenessProbe"] == {"httpGet": {"path": "/health", "port": 8000}, "initialDelaySeconds": 30,
                                      "periodSeconds": 15, "timeoutSeconds": 5, "failureThreshold": 5}
    # compose `depends_on: db (service_healthy)` -> init container waiting for db:5432, with the app's own image.
    [init] = app_pod["initContainers"]
    assert init["name"] == "wait-for-db" and init["image"] == app_c["image"]
    assert init["command"][:2] == ["sh", "-c"] and init["command"][3:] == ["wait-for", "db", "5432"]
    assert init["securityContext"] == {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
    assert "depends_on" in main and "wait-for-db" in main

    # External access like the hand-written file: MetalLB LoadBalancer on port 80 -> 8000.
    svc = docs[("Service", "app")]
    assert svc["spec"]["type"] == "LoadBalancer"
    assert svc["metadata"]["annotations"] == {"metallb.universe.tf/loadBalancerIPs": "CHANGE_ME_METALLB_IP"}
    assert [(p["port"], p["targetPort"]) for p in svc["spec"]["ports"]] == [(80, "tcp-8000")]
    assert docs[("Service", "db")]["spec"]["type"] == "ClusterIP"

    secret = yaml.safe_load_all(files["openshift/webapp-secret.yaml"])
    s = next(d for d in secret if d)
    assert s["metadata"]["name"] == "webapp-env"
    assert set(s["stringData"]) == {"POSTGRES_PASSWORD", "DATABASE_URL", "SESSION_SECRET", "ADMIN_PASSWORD"}
    assert set(s["stringData"].values()) == {PLACEHOLDER}

    loader = files["openshift/webapp-code-loader.yaml"]
    assert "oc rsync /opt/webapp/app/ code-loader:/code/app-code/" in loader
    assert "claimName: app-code" in loader

    # Steps a person needs, in the header.
    for step in ("oc new-project webapp", "add-scc-to-user anyuid -z webapp-db -n webapp", "CHANGE_ME_METALLB_IP",
                 "oc apply -f webapp.yaml", "webapp-code-loader.yaml"):
        assert step in main, step

    report = validate_manifests(files, namespace="webapp")
    assert report["passed"], [i for i in report["schema"]["issues"] + report["security"]["issues"]
                               if i["severity"] == "error"]
    rules = {i["rule"] for i in report["security"]["issues"]}
    assert "SEC_ANYUID" in rules and "SEC_RUN_AS_NON_ROOT" not in rules


def test_route_access_and_fixed_ip():
    _, _, routed = _render("route")
    docs = _docs(routed.files["openshift/webapp.yaml"])
    route = docs[("Route", "app")]["spec"]
    assert route["tls"]["termination"] == "edge" and route["to"]["name"] == "app"
    assert docs[("Service", "app")]["spec"]["type"] == "ClusterIP"
    _, _, fixed = _render("loadbalancer", "10.0.0.50")
    main = fixed.files["openshift/webapp.yaml"]
    assert "CHANGE_ME_METALLB_IP" not in main
    assert _docs(main)[("Service", "app")]["metadata"]["annotations"]["metallb.universe.tf/loadBalancerIPs"] == "10.0.0.50"
    _, _, custom = _render("loadbalancer", load_balancer_port=8080)
    ports = _docs(custom.files["openshift/webapp.yaml"])[("Service", "app")]["spec"]["ports"]
    assert [(p["port"], p["targetPort"]) for p in ports] == [(8080, "tcp-8000")]


def test_without_depends_on_label_there_is_no_init_container():
    import copy
    raw = copy.deepcopy(CONTAINERS)
    for c in raw:
        c["Config"]["Labels"].pop("com.docker.compose.depends_on")
    _, plan, result = _render(containers_raw=raw)
    app_pod = _docs(result.files["openshift/webapp.yaml"])[("Deployment", "app")]["spec"]["template"]["spec"]
    assert "initContainers" not in app_pod
    assert any(n.field == "depends_on" and "Compose older than 2.20" in n.message for n in plan.services["app"].notes)
    assert validate_manifests(result.files, namespace="webapp")["passed"]


def test_http_probe_and_depends_on_parsing():
    from app.services.quick import http_probe, parse_depends_on
    assert http_probe(["/bin/sh", "-c", "curl -fsS http://localhost:8080/healthz || exit 1"], {8080}) == ("/healthz", 8080)
    assert http_probe(["wget", "-q", "-O-", "http://127.0.0.1/"], {80}) == ("/", 80)
    assert http_probe(["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"],
                      {8000}) == ("/health", 8000)
    assert http_probe(["curl", "-k", "https://localhost:8443/health"], {8443}) is None  # TLS: stays exec
    assert http_probe(["curl", "http://localhost:9999/health"], {8000}) is None  # not a container port
    assert http_probe(["/bin/sh", "-c", "pg_isready -U x"], {5432}) is None
    assert parse_depends_on("db:service_healthy:false,cache:service_started:true") == [
        ("db", "service_healthy"), ("cache", "service_started")]
    assert parse_depends_on("") == [] and parse_depends_on("db") == [("db", "service_started")]


def test_init_container_must_be_restricted():
    _, _, result = _render()
    files = dict(result.files)
    docs = [d for d in yaml.safe_load_all(files["openshift/webapp.yaml"]) if d]
    app = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "app")
    app["spec"]["template"]["spec"]["initContainers"][0]["securityContext"] = {"privileged": True}
    files["openshift/webapp.yaml"] = yaml.safe_dump_all(docs, sort_keys=False)
    report = validate_manifests(files, namespace="webapp")
    assert not report["passed"]
    assert any(i["rule"] == "SEC_PRIVILEGED" and "wait-for-db" in i["message"] for i in report["security"]["issues"])


# ------------------------------------------------------------------ step-by-step layout (wizard default)
STEP_FILES = ["01-namespace.yaml", "02-pvc.yaml", "03-secret.yaml", "04-db.yaml", "05-db-service.yaml",
              "06-code-loader.yaml", "07-deployment.yaml", "08-app-service.yaml"]


def _objects(text: str) -> list[tuple[str, str]]:
    return [(d["kind"], d["metadata"]["name"]) for d in yaml.safe_load_all(text) if d]


def test_step_layout_splits_the_manual_procedure_into_numbered_files():
    _, plan, result = _render(layout="steps")
    files = result.files
    assert plan.layout == "steps" and plan.services["db"].tier == "database" and plan.services["app"].tier == "app"
    assert sorted(files) == ["migration-metadata.json"] + [f"openshift/{f}" for f in STEP_FILES]
    every = "".join(files.values())
    for secret in (DB_PW, SESSION, ADMIN_PW):
        assert secret not in every
    for i, name in enumerate(STEP_FILES, 1):
        text = files[f"openshift/{name}"]
        assert text.startswith(f"# Step {i} of {len(STEP_FILES)}: "), name
        assert ("# Next: " in text) == (i < len(STEP_FILES))
        if i < len(STEP_FILES):
            assert f"# Next: {STEP_FILES[i]}" in text

    f = {name: files[f"openshift/{name}"] for name in STEP_FILES}
    assert _objects(f["01-namespace.yaml"]) == [("Namespace", "webapp")]
    assert "podman tag postgres:16 $REG/webapp/postgres:16" in f["01-namespace.yaml"]
    assert "oc new-project webapp" in f["01-namespace.yaml"]
    assert sorted(_objects(f["02-pvc.yaml"])) == [("PersistentVolumeClaim", c) for c in ("app-code", "app-data", "db-data")]
    assert _objects(f["03-secret.yaml"]) == [("Secret", "webapp-env")] and PLACEHOLDER in f["03-secret.yaml"]
    assert _objects(f["04-db.yaml"]) == [("ServiceAccount", "webapp-db"), ("Deployment", "db")]
    assert "oc adm policy add-scc-to-user anyuid -z webapp-db -n webapp" in f["04-db.yaml"]
    assert "oc rollout status deployment/db -n webapp" in f["04-db.yaml"]
    assert _objects(f["05-db-service.yaml"]) == [("Service", "db")]
    loader = f["06-code-loader.yaml"]
    assert _objects(loader) == [("Pod", "code-loader")]
    assert "oc rsync /opt/webapp/app/ code-loader:/code/app-code/" in loader
    assert loader.index("oc rsync") < loader.index("oc delete pod code-loader -n webapp")
    assert _objects(f["07-deployment.yaml"]) == [("Deployment", "app")]
    assert _objects(f["08-app-service.yaml"]) == [("Service", "app")]
    assert "CHANGE_ME_METALLB_IP" in f["08-app-service.yaml"].split("---")[0]  # header tells to replace it

    meta = json.loads(files["migration-metadata.json"])
    assert meta["layout"] == "steps"
    assert meta["apply"] == [f"openshift/{n}" for n in ("02-pvc.yaml", "04-db.yaml", "05-db-service.yaml",
                                                        "07-deployment.yaml", "08-app-service.yaml")]
    report = validate_manifests(files, namespace="webapp")
    assert report["passed"], report["summary"]
    assert not [i for i in report["schema"]["issues"] if i["rule"].startswith(("KUSTOMIZE", "SCHEMA_YAML"))]
    assert _render(layout="steps")[2].digest == result.digest  # deterministic


def test_step_layout_leaves_out_empty_steps_and_keeps_numbers_consecutive():
    _, plan, _ = _render(layout="steps", external_access="route")
    plan.services["db"].include = False
    plan.services["app"].storage = []
    plan.services["app"].wait_for = []
    files = render(plan, {}, {}).files
    assert sorted(files) == ["migration-metadata.json", "openshift/01-namespace.yaml", "openshift/02-deployment.yaml",
                             "openshift/03-app-service.yaml"]
    assert files["openshift/03-app-service.yaml"].startswith("# Step 3 of 3: expose the application")
    assert ("Route", "app") in _objects(files["openshift/03-app-service.yaml"])


def test_step_layout_package_lists_the_steps_and_applies_them_in_order():
    from app.migration.package import build_package

    from .test_validation_package import _members, _package_input

    _, _, result = _render(layout="steps")
    blob, _, names = build_package(_package_input(files=result.files, manifest_digest=result.digest,
                                                  validation=validate_manifests(result.files, namespace="webapp")))
    members = _members(blob)
    root = "migration-package-legacy-v1"
    readme = members[f"{root}/README.md"][1]
    assert "## Step by step" in readme
    assert "1. `01-namespace.yaml`: create the namespace" in readme
    assert "6. `06-code-loader.yaml`: copy the application code" in readme
    deploy = members[f"{root}/scripts/04-deploy.sh"][1]
    assert ('apply -f openshift/02-pvc.yaml -f openshift/04-db.yaml -f openshift/05-db-service.yaml '
            '-f openshift/07-deployment.yaml -f openshift/08-app-service.yaml') in deploy
    assert "openshift/kustomization.yaml" not in names

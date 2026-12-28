"""End-to-end smoke test against a running deployment (run by smoke-test.sh inside the backend image).

Exercises: nginx -> API proxy, login, project, multi-file upload of the demo Compose project,
invocation + resolution on PostgreSQL, per-service environment views, secret masking, the
job system (API queues, worker executes) with SSE progress through nginx, and compatibility findings.
Never prints credentials or unmasked values.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import sys
import tarfile
import time
from pathlib import Path

import httpx
import yaml

UI = os.environ.get("SMOKE_UI_URL", "http://frontend:8080")
API = f"{UI}/api/v1"
USER = os.environ.get("SMOKE_USER") or os.environ.get("CMP_BOOTSTRAP_ADMIN_USERNAME") or "admin"
PASSWORD = os.environ.get("SMOKE_PASSWORD") or os.environ.get("CMP_BOOTSTRAP_ADMIN_PASSWORD") or ""
FIXTURE = Path(os.environ.get("SMOKE_FIXTURE", "/tmp/s/fixtures/demo-project"))
DEMO_FILES = ["docker-compose.yml", "docker-compose.database.yml", "docker-compose.override.yml"]
PLAINTEXT_MARKERS = ["demo-fixture-not-a-real-secret", "demo-fixture-pass", "demo-fixture-password", "demo-fixture-token"]

passed: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        print(f"FAIL  {name}  {detail}")
        sys.exit(1)
    passed.append(name)
    print(f"ok    {name}")


def ok(r: httpx.Response, *codes: int) -> dict:
    if r.status_code not in (codes or (200,)):
        print(f"FAIL  {r.request.method} {r.request.url.path} -> {r.status_code}: {r.text[:500]}")
        sys.exit(1)
    return r.json()


def no_plaintext(name: str, payload: object) -> None:
    text = json.dumps(payload)
    leaked = [m for m in PLAINTEXT_MARKERS if m in text]
    check(name, not leaked, f"plaintext secret marker(s) found: {leaked}")


def main() -> None:
    if not PASSWORD:
        print("FAIL  no admin password (set SMOKE_PASSWORD or CMP_BOOTSTRAP_ADMIN_PASSWORD)")
        sys.exit(1)
    c = httpx.Client(timeout=60)

    # 1. nginx serves the SPA and proxies the API
    if os.environ.get("SMOKE_SKIP_UI") != "1":  # only for running against a bare API without nginx
        r = c.get(f"{UI}/")
        check("ui index served by nginx", r.status_code == 200 and 'id="root"' in r.text)
        check("security headers present", "content-security-policy" in r.headers)
    check("api health via nginx proxy", ok(c.get(f"{API}/health")).get("status") == "ok")

    # 2. auth
    tok = ok(c.post(f"{API}/auth/login", json={"username": USER, "password": PASSWORD}))["access_token"]
    c.headers["Authorization"] = f"Bearer {tok}"
    me = ok(c.get(f"{API}/auth/me"))
    check("login", me["username"] == USER, me.get("role", ""))

    # 3. project + multi-file upload
    project = ok(c.post(f"{API}/projects", json={"name": f"smoke-{time.strftime('%Y%m%d-%H%M%S')}",
                                                 "description": "created by smoke-test.sh"}), 201)
    files = sorted(p for p in FIXTURE.rglob("*") if p.is_file())
    rel = [p.relative_to(FIXTURE).as_posix() for p in files]
    multipart = [("files", (p.name, p.read_bytes(), "application/octet-stream")) for p in files]
    up = ok(c.post(f"{API}/projects/{project['id']}/sources/upload", files=multipart,
                   data={"paths": rel, "accept_suggested_roles": "true"}), 201)
    check("upload demo project", len(rel) >= 7, f"{len(rel)} files")
    no_plaintext("upload response has no plaintext secrets", up)

    # 4. invocation + resolution (PostgreSQL persistence)
    inv = ok(c.post(f"{API}/projects/{project['id']}/compose-invocations",
                    json={"name": "default", "compose_files": DEMO_FILES}), 201)
    res = ok(c.post(f"{API}/compose-invocations/{inv['id']}/resolve"))
    check("resolve multi-file compose", res.get("project_name") == "demo" and res.get("services") == ["api", "db", "worker"],
          str({k: res.get(k) for k in ("project_name", "services")}))

    # 5. per-service environment (no project-wide dictionary) + masking
    view = ok(c.get(f"{API}/compose-invocations/{inv['id']}/environment", params={"view": "by_service"}))
    api = {v["variable_name"]: v for v in view["services"]["api"]}
    worker = {v["variable_name"]: v for v in view["services"]["worker"]}
    check("per-service values kept separate",
          api["DATABASE_HOST"]["value"] == "db" and worker["DATABASE_HOST"]["value"] == "worker-db.internal")
    check("provenance recorded", api["APP_MODE"]["source_file"] == "api/.env" and api["APP_MODE"]["source_line"] == 3)
    check("sensitive value masked", api["API_SECRET_KEY"]["value"] == "********" and api["API_SECRET_KEY"]["is_sensitive"])
    no_plaintext("environment view has no plaintext secrets", view)
    unresolved = ok(c.get(f"{API}/compose-invocations/{inv['id']}/environment", params={"view": "unresolved"}))
    check("unset variable reported, not invented",
          [(v["service_name"], v["variable_name"]) for v in unresolved["variables"]] == [("worker", "FEATURE_FLAG")])
    model = ok(c.get(f"{API}/compose-invocations/{inv['id']}/effective-model"))
    check("ADM effective model", model["adm"]["schema_version"] == "adm/v1")
    no_plaintext("effective model has no plaintext secrets", model)

    # 6. job system: API queues, worker executes, SSE progress through nginx
    job = ok(c.post(f"{API}/jobs", json={"type": "compatibility.analyze", "params": {"invocation_id": inv["id"]}}), 202)
    check("job queued", job["status"] in ("queued", "running", "succeeded"), job["status"])
    events: list[str] = []
    final = None
    with c.stream("GET", f"{API}/jobs/{job['id']}/stream", timeout=httpx.Timeout(10, read=120)) as s:
        check("sse content type", s.headers.get("content-type", "").startswith("text/event-stream"))
        kind = None
        for line in s.iter_lines():
            if line.startswith("event:"):
                kind = line.split(":", 1)[1].strip()
                events.append(kind)
            elif line.startswith("data:") and kind == "end":
                final = json.loads(line.split(":", 1)[1])
                break
    check("sse stream delivered events and end", final is not None and len(events) >= 2, f"events={events}")
    check("worker executed job", final["status"] == "succeeded",
          f"status={final['status']} error={final.get('error_code')}: {final.get('error_message')}")
    replay = ok(c.get(f"{API}/jobs/{job['id']}/events"))
    check("job events persisted", len(replay["events"]) >= 2, f"{len(replay['events'])} events")

    # 7. deterministic compatibility findings
    findings = ok(c.get(f"{API}/projects/{project['id']}/compatibility-findings"))
    check("compatibility findings produced", findings["total"] > 0, json.dumps(findings["severity_counts"]))
    no_plaintext("findings have no plaintext secrets", findings)

    # 8. migration lifecycle (evidence gates), plan, deterministic manifests
    mig = ok(c.post(f"{API}/projects/{project['id']}/migrations",
                    json={"name": "smoke", "invocation_id": inv["id"], "target_namespace": "smoke-demo"}), 201)
    check("migration pinned to the snapshot", mig["snapshot_version"] == res.get("version"), mig["state"])
    check("gate: environment approval required", mig["state"] == "CONFIGURATION_REVIEW", mig["state"])
    ok(c.post(f"{API}/projects/{project['id']}/environment/approve",
              json={"acknowledge_findings": True, "reason": "smoke test"}))
    mig = ok(c.post(f"{API}/migrations/{mig['id']}/refresh"))
    check("gate: approval advances the state", mig["state"] == "COMPATIBILITY_REVIEW", mig["state"])
    plan = ok(c.post(f"{API}/migrations/{mig['id']}/plan", json={}))
    check("default plan valid", plan["state"] == "PLAN_READY" and not plan["validation"]["errors"],
          json.dumps(plan["validation"]["errors"])[:300])
    gen = ok(c.post(f"{API}/migrations/{mig['id']}/generate"))
    check("manifests generated", gen["created"] and gen["state"] == "MANIFESTS_GENERATED", gen["state"])
    again = ok(c.post(f"{API}/migrations/{mig['id']}/generate"))
    check("renderer deterministic (same digest, no new version)",
          not again["created"] and again["manifest_set"]["digest"] == gen["manifest_set"]["digest"])
    ms = ok(c.get(f"{API}/migrations/{mig['id']}/manifests/{gen['manifest_set']['version']}"))
    docs = [d for p, text in ms["files"].items() if p.endswith(".yaml") for d in yaml.safe_load_all(text)]
    kinds = sorted({d["kind"] for d in docs if d})
    check("manifests parse as YAML", {"Deployment", "StatefulSet", "Service", "ConfigMap", "Secret"} <= set(kinds),
          ", ".join(kinds))
    no_plaintext("manifests have no plaintext secrets", ms["files"])
    check("secrets rendered as placeholders", "__CMP_PLACEHOLDER__" in json.dumps(ms["files"]))

    # 9. offline validation, four-eyes approval, migration package
    val = ok(c.post(f"{API}/migrations/{mig['id']}/validate"))
    check("manifests pass offline validation", val["report"]["passed"] and val["state"] == "VALIDATED",
          json.dumps(val["report"]["summary"]))
    sub = ok(c.post(f"{API}/migrations/{mig['id']}/submit", json={"comment": "smoke test"}))
    check("submitted for approval", sub["state"] == "AWAITING_APPROVAL", sub["state"])
    r = c.post(f"{API}/migrations/{mig['id']}/approve", json={"reason": "self-approval must fail"})
    check("submitter cannot approve (four-eyes)", r.status_code == 403, f"{r.status_code} {r.text[:200]}")
    reviewer_name = f"smoke-reviewer-{time.strftime('%Y%m%d%H%M%S')}"
    reviewer_pw = secrets.token_urlsafe(24)  # ephemeral, never printed
    reviewer = ok(c.post(f"{API}/admin/users", json={"username": reviewer_name, "password": reviewer_pw,
                                                     "display_name": "Smoke reviewer", "role": "reviewer"}), 201)
    ok(c.post(f"{API}/projects/{project['id']}/members", json={"user_id": reviewer["id"], "role": "reviewer"}), 201)
    rtok = ok(c.post(f"{API}/auth/login", json={"username": reviewer_name, "password": reviewer_pw}))["access_token"]
    appr = ok(c.post(f"{API}/migrations/{mig['id']}/approve", json={"reason": "smoke test"},
                     headers={"Authorization": f"Bearer {rtok}"}))
    check("second reviewer approves", appr["state"] == "APPROVED", appr["state"])
    pkg = c.get(f"{API}/migrations/{mig['id']}/package")
    check("package downloaded", pkg.status_code == 200 and pkg.headers.get("content-type") == "application/gzip",
          f"{pkg.status_code} {pkg.text[:200] if pkg.status_code != 200 else ''}")
    check("package digest header matches", hashlib.sha256(pkg.content).hexdigest() == pkg.headers.get("x-package-sha256"))
    with tarfile.open(fileobj=io.BytesIO(pkg.content), mode="r:gz") as tar:
        members = {m.name: tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}
    names = [n.split("/", 1)[1] for n in members]
    check("package layout (§18)", {"README.md", "SHA256SUMS", "openshift/kustomization.yaml",
                                    "scripts/01-preflight.sh", "validation/security-report.json"} <= set(names),
          ", ".join(sorted(names))[:400])
    blob = b"\n".join(members.values()).decode("utf-8", "replace")
    check("package has no plaintext secrets", not [m for m in PLAINTEXT_MARKERS if m in blob])
    check("package README records the approval", f"APPROVED by {reviewer_name}" in blob)

    print(f"\nPASSED {len(passed)} checks. project={project['name']} id={project['id']}")
    print(f"findings by severity: {json.dumps(findings['severity_counts'])}")


if __name__ == "__main__":
    main()

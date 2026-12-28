"""Compatibility rule engine (spec §9) — rules, persistence and API."""

from __future__ import annotations

import json

from app.adm.builder import ADMBuilder
from app.analysis.engine import analyze, finding_fingerprint
from app.analysis.rules import RULES, split_image_ref
from app.compose.resolver import InvocationSpec, resolve_invocation

from .conftest import FIXTURES, make_fs
from .test_adm import KEY, MemorySink
from .test_api import ADMIN_PW, DEMO_FILES, client, demo, login, make_user  # noqa: F401  (fixtures)

HOSTILE = {
    "docker-compose.yml": """
        services:
          app:
            image: myorg/app
            user: root
            privileged: true
            cap_add: [SYS_ADMIN, NET_BIND_SERVICE]
            network_mode: host
            pid: host
            devices: ["/dev/fuse:/dev/fuse"]
            security_opt: ["seccomp:unconfined"]
            volumes:
              - /var/run/docker.sock:/var/run/docker.sock
              - /srv/data:/data
              - ./config/app.conf:/etc/app/app.conf:ro
              - shared:/shared
              - /scratch
              - /etc/ssl/certs:/etc/ssl/certs:ro
            ports: ["80:80"]
            environment:
              UPSTREAM_URL: http://10.20.30.40:9000
              DB_PASSWORD: s3cr3t-value-10.1.1.1
              REQUESTS_CA_BUNDLE: /etc/ssl/certs/ca.pem
            sysctls: {net.core.somaxconn: "1024"}
            extra_hosts: ["legacy:192.168.1.5"]
            platform: linux/arm64
            healthcheck: {disable: true}
          db:
            image: postgres:16
            user: "999:999"
            depends_on:
              app: {condition: service_healthy}
            volumes: [shared:/backup]
            networks:
              backend: {ipv4_address: 172.20.0.10}
            deploy:
              resources:
                limits: {memory: 512M, cpus: "1"}
                reservations: {memory: 256M, cpus: "0.5"}
        networks:
          backend: {}
        volumes:
          shared: {}
    """,
}


def build(files: dict[str, str]):
    fs = make_fs(files)
    spec = InvocationSpec(compose_files=["docker-compose.yml"])
    return ADMBuilder(MemorySink(), KEY).build(resolve_invocation(fs, spec), fs, spec)


def by_rule(hits, component=None):
    out: dict[str, list] = {}
    for h in hits:
        if component is None or h.component == component:
            out.setdefault(h.rule_id, []).append(h)
    return out


def test_hostile_service_triggers_expected_rules():
    hits = analyze(build(HOSTILE))
    app = by_rule(hits, "app")
    assert app["SEC-001"][0].severity == "high"  # user: root
    assert app["SEC-003"][0].severity == "critical"
    caps = {h.evidence["capability"]: h.severity for h in app["SEC-004"]}
    assert caps == {"SYS_ADMIN": "high", "NET_BIND_SERVICE": "medium"}
    assert app["SEC-005"][0].severity == "high" and app["SEC-006"][0].severity == "high"
    assert app["SEC-007"][0].evidence["device"] == "/dev/fuse:/dev/fuse"
    assert app["SEC-008"][0].severity == "medium"
    mounts = {h.evidence["target"]: h.severity for h in app["STO-001"]}
    assert mounts["/var/run/docker.sock"] == "critical"
    assert mounts["/data"] == "high"
    assert mounts["/etc/app/app.conf"] == "medium"  # project-relative config file
    assert app["STO-003"][0].evidence["volume"] == "shared"
    assert app["STO-004"][0].evidence["target"] == "/scratch"
    assert app["NET-001"][0].evidence["port"] == 80
    assert "NET-003" in app
    ip_hits = {h.discriminator for h in app["NET-002"]}
    assert ip_hits == {"env:UPSTREAM_URL", "extra_hosts:legacy"}  # sensitive DB_PASSWORD never inspected
    assert {h.discriminator for h in app["TLS-001"]} == {"env:REQUESTS_CA_BUNDLE", "mount:/etc/ssl/certs"}
    assert app["HC-002"] and "HC-001" not in app
    assert {h.evidence["field"] for h in app["CMP-001"]} >= {"sysctls", "extra_hosts", "platform"}
    assert next(h for h in app["CMP-001"] if h.evidence["field"] == "sysctls").severity == "high"
    assert app["IMG-001"][0].severity == "high"  # platform linux/arm64 vs amd64 target
    assert app["REG-002"][0].evidence["tag"] == "latest"
    scc = app["SEC-009"][0]
    assert {"SEC-001", "SEC-003", "SEC-004", "SEC-005", "SEC-006", "SEC-007", "STO-001"} <= set(scc.evidence["triggered_by"])

    db = by_rule(hits, "db")
    assert db["SEC-002"][0].evidence["user"] == "999:999"
    assert "SEC-001" not in db
    assert db["DEP-001"][0].severity == "medium"
    assert db["NET-002"][0].evidence["address"] == "172.20.0.10"
    assert db["STO-002"][0].evidence["expected_paths"][0] == "/var/lib/postgresql/data"  # /backup is not the data dir
    assert "RES-001" not in db
    assert "SEC-009" not in db


def test_source_references_point_to_file_and_line():
    hits = analyze(build(HOSTILE))
    priv = next(h for h in hits if h.rule_id == "SEC-003")
    assert priv.source_file == "docker-compose.yml" and priv.source_line == 5
    env_ip = next(h for h in hits if h.discriminator == "env:UPSTREAM_URL")
    assert env_ip.source_file == "docker-compose.yml" and env_ip.source_line == 20


def test_no_sensitive_values_in_findings():
    blob = json.dumps([h.__dict__ for h in analyze(build(HOSTILE))])
    assert "s3cr3t-value" not in blob


def test_runtime_evidence_and_unknown_user():
    model = build({"docker-compose.yml": "services:\n  web:\n    image: nginx:1.25\n"})
    hits = by_rule(analyze(model))
    assert hits["SEC-001"][0].severity == "medium"  # unknown without image evidence
    assert hits["IMG-001"][0].discriminator == "unverified"
    runtime = {"web": [{"name": "web-1", "user": "", "privileged": True, "cap_add": ["NET_ADMIN"],
                        "image": {"user": "", "architecture": "arm64", "volumes": ["/var/cache/nginx"],
                                  "repo_digests": []}}]}
    hits = by_rule(analyze(model, runtime))
    assert hits["SEC-001"][0].severity == "high" and hits["SEC-001"][0].evidence["source"] == "image"
    assert hits["SEC-003"][0].evidence["runtime_containers"] == ["web-1"]
    assert hits["SEC-004"][0].evidence["capability"] == "NET_ADMIN"
    assert hits["IMG-001"][0].evidence["architecture"] == "arm64"
    assert hits["STO-002"][0].evidence["path"] == "/var/cache/nginx"


def test_disabled_services_are_skipped_and_fingerprints_stable():
    model = build({"docker-compose.yml": """
        services:
          a: {image: "busybox:1", profiles: [debug]}
          b: {image: "busybox:1"}
    """})
    hits = analyze(model)
    assert {h.component for h in hits} == {"b"}
    again = analyze(model)
    assert [finding_fingerprint(h) for h in hits] == [finding_fingerprint(h) for h in again]


def test_split_image_ref():
    assert split_image_ref("postgres:15") == ("docker.io", "postgres", "15", None)
    assert split_image_ref("registry.local:5000/team/app@sha256:ab") == ("registry.local:5000", "team/app", None, "sha256:ab")
    assert split_image_ref("localhost/app:1") == ("localhost", "app", "1", None)


# ------------------------------------------------------------------------ API
def test_analysis_api_flow(client, demo):  # noqa: F811
    pid, inv_id, eng = demo["project"]["id"], demo["inv"]["id"], demo["eng"]
    rules = client.get("/api/v1/compatibility-rules", headers=eng).json()
    assert {r["rule_id"] for r in rules} == set(RULES)

    r = client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=eng)
    assert r.status_code == 200, r.text
    first = r.json()
    assert first["new"] == first["detected"] > 0 and first["services_with_runtime_evidence"] == []

    res = client.get(f"/api/v1/projects/{pid}/compatibility-findings", headers=eng).json()
    f = res["findings"][0]
    assert set(f) >= {"rule_id", "severity", "component", "source_reference", "description", "recommendation",
                      "auto_fix_allowed", "requires_approval", "status"}
    assert res["total"] == first["detected"]
    hc = client.get(f"/api/v1/projects/{pid}/compatibility-findings?rule_id=HC-001&service=api", headers=eng).json()
    assert hc["total"] == 1
    hc_id = hc["findings"][0]["id"]

    # Reason required; `fixed` is reserved for validation.
    assert client.patch(f"/api/v1/compatibility-findings/{hc_id}", headers=eng,
                        json={"status": "accepted_risk"}).status_code == 422
    assert client.patch(f"/api/v1/compatibility-findings/{hc_id}", headers=eng,
                        json={"status": "fixed", "reason": "done"}).status_code == 422
    ok = client.patch(f"/api/v1/compatibility-findings/{hc_id}", headers=eng,
                      json={"status": "resolved_pending_validation", "reason": "probe evidence added"})
    assert ok.status_code == 200 and ok.json()["status"] == "resolved_pending_validation"

    # Re-analysis: nothing changed in the configuration, so the "resolved" finding is reopened.
    second = client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=eng).json()
    assert second["new"] == 0 and second["reopened"] == 1
    hc = client.get(f"/api/v1/projects/{pid}/compatibility-findings?rule_id=HC-001&service=api", headers=eng).json()
    row = hc["findings"][0]
    assert row["status"] == "open" and [h["to"] for h in row["history"]] == ["resolved_pending_validation", "open"]

    # Accepted risk survives re-analysis.
    client.patch(f"/api/v1/compatibility-findings/{hc_id}", headers=eng,
                 json={"status": "accepted_risk", "reason": "API is behind an external health monitor"})
    client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=eng)
    row = client.get(f"/api/v1/projects/{pid}/compatibility-findings?rule_id=HC-001&service=api",
                     headers=eng).json()["findings"][0]
    assert row["status"] == "accepted_risk"

    # Runtime evidence from inspect imports changes the user finding (fixture runs as UID 1001).
    for kind, name in (("container", "containers.json"), ("image", "images.json")):
        client.post(f"/api/v1/projects/{pid}/inspect-import", headers=eng,
                    files=[("file", (name, (FIXTURES / "inspect" / name).read_bytes(), "application/json"))],
                    data={"kind": kind})
    third = client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=eng).json()
    assert third["services_with_runtime_evidence"] == ["api"]
    api = client.get(f"/api/v1/projects/{pid}/compatibility-findings?service=api", headers=eng).json()["findings"]
    rules_now = {f["rule_id"]: f for f in api}
    assert rules_now["SEC-002"]["evidence"]["user"] == "1001" and "SEC-001" not in rules_now
    gone = client.get(f"/api/v1/projects/{pid}/compatibility-findings?service=api&include_undetected=true",
                      headers=eng).json()["findings"]
    assert any(f["rule_id"] == "SEC-001" and not f["detected"] for f in gone)
    assert "runtime-fixture-secret" not in json.dumps(gone)

    audit = client.get(f"/api/v1/projects/{pid}/audit", headers=demo["admin"]).json()["items"]
    assert {"analysis.run", "finding.status"} <= {a["action"] for a in audit}


def test_analysis_rbac_and_unresolved(client, demo):  # noqa: F811
    pid, inv_id = demo["project"]["id"], demo["inv"]["id"]
    viewer = make_user(client, demo["admin"], "viewer1", "viewer")
    assert client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=viewer).status_code == 403
    client.post(f"/api/v1/compose-invocations/{inv_id}/analyze", headers=demo["eng"])
    fid = client.get(f"/api/v1/projects/{pid}/compatibility-findings", headers=demo["eng"]).json()["findings"][0]["id"]
    assert client.patch(f"/api/v1/compatibility-findings/{fid}", headers=viewer,
                        json={"status": "not_applicable", "reason": "n/a"}).status_code == 403
    reviewer = make_user(client, demo["admin"], "rev1", "reviewer")
    body = {"status": "not_applicable", "reason": "not relevant"}
    # Not a project member: the project (and its findings) are invisible.
    assert client.patch(f"/api/v1/compatibility-findings/{fid}", headers=reviewer, json=body).status_code == 404
    rev_id = next(u["id"] for u in client.get("/api/v1/admin/users", headers=demo["admin"]).json()
                  if u["username"] == "rev1")
    assert client.post(f"/api/v1/projects/{pid}/members", headers=demo["admin"],
                       json={"user_id": rev_id, "role": "reviewer"}).status_code == 201
    r = client.patch(f"/api/v1/compatibility-findings/{fid}", headers=reviewer, json=body)
    assert r.status_code == 200 and r.json()["status"] == "not_applicable"
    new_inv = client.post(f"/api/v1/projects/{pid}/compose-invocations", headers=demo["eng"],
                          json={"name": "unresolved", "compose_files": DEMO_FILES}).json()
    r = client.post(f"/api/v1/compose-invocations/{new_inv['id']}/analyze", headers=demo["eng"])
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_resolved"

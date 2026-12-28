"""Phase 3 slice B: offline manifest validation, approval (four-eyes) and the migration package (spec §18)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import shutil
import subprocess
import tarfile

import pytest
import yaml

from app.migration.package import PackageInput, build_package
from app.migration.planner import build_plan
from app.migration.renderer import PLACEHOLDER, render
from app.migration.validate import validate_manifests

from .test_analysis import HOSTILE
from .test_api import PLAINTEXT_SECRETS, client, demo, make_user  # noqa: F401  (fixtures)
from .test_migration import _env, _model


def _rendered():
    plan = build_plan(_model(HOSTILE), namespace="team-a", app_name="legacy")
    plan.services["app"].route.enabled = True
    return render(plan, _env(), {"migration": {"id": "m1"}})


def _rules(report):
    return {(i["severity"], i["rule"]) for i in report["schema"]["issues"] + report["security"]["issues"]}


def _edit(files, path, fn):
    doc = yaml.safe_load(files[path])
    fn(doc)
    out = dict(files)
    out[path] = yaml.safe_dump(doc, sort_keys=False)
    return out


# ------------------------------------------------------------------------------- validator
def test_rendered_manifests_pass_and_report_is_deterministic():
    r = _rendered()
    a = validate_manifests(r.files, namespace="team-a")
    b = validate_manifests(r.files, namespace="team-a")
    assert a == b
    assert a["passed"] and a["summary"]["errors"] == 0, a["schema"]["issues"] + a["security"]["issues"]
    assert a["schema"]["engines"] == ["cmp-schema/1"] and a["security"]["policy"] == "restricted-v2"
    assert a["cluster"]["status"] == "not_configured"
    rules = _rules(a)
    assert ("info", "SEC_PROVISION_SECRET") in rules and ("info", "REF_EXTERNAL") in rules
    assert ("warning", "SEC_IMAGE_UNMAPPED") in rules  # no registry mapping in this plan
    kinds = {x["kind"] for x in a["resources"]}
    assert {"Deployment", "StatefulSet", "Service", "Route", "PersistentVolumeClaim", "Secret"} <= kinds


def test_statefulset_without_ports_gets_its_governing_service():
    files = _rendered().files
    headless = yaml.safe_load(files["openshift/networking/db-headless-service.yaml"])
    assert headless["spec"]["clusterIP"] == "None" and "ports" not in headless["spec"]
    assert "networking/db-headless-service.yaml" in yaml.safe_load(files["openshift/kustomization.yaml"])["resources"]


@pytest.mark.parametrize("path,mutate,rule", [
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"]["containers"][0]["securityContext"].update(privileged=True),
     "SEC_PRIVILEGED"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"]["containers"][0]["securityContext"].pop("allowPrivilegeEscalation"),
     "SEC_PRIVILEGE_ESCALATION"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"].update(hostNetwork=True), "SEC_HOST_NAMESPACE"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"].setdefault("volumes", []).append(
         {"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}), "SEC_HOST_PATH"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"]["securityContext"].update(runAsNonRoot=False), "SEC_RUN_AS_NON_ROOT"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"].update(
         add=["SYS_ADMIN"]), "SEC_CAPABILITIES_ADD"),
    ("openshift/secret-templates/app-secret.yaml",
     lambda d: d["stringData"].update(DB_PASSWORD="hunter2"), "SEC_LITERAL_SECRET"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["metadata"].update(namespace="other"), "SCHEMA_NAMESPACE"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["selector"]["matchLabels"].update({"x": "y"}), "SCHEMA_SELECTOR"),
    ("openshift/workloads/app-deployment.yaml",
     lambda d: d["spec"]["template"]["spec"]["containers"][0].update(image="${REGISTRY}/app:1"), "SCHEMA_IMAGE"),
    ("openshift/networking/app-route.yaml", lambda d: d["spec"]["to"].update(name="missing"), "REF_ROUTE_SERVICE"),
    ("openshift/networking/app-service.yaml", lambda d: d["spec"]["selector"].update({"x": "y"}),
     "REF_SERVICE_SELECTOR"),
    ("openshift/kustomization.yaml", lambda d: d["resources"].append("secret-templates/app-secret.yaml"),
     "KUSTOMIZE_PLACEHOLDER_SECRET"),
    ("openshift/kustomization.yaml", lambda d: d["resources"].append("workloads/ghost.yaml"), "KUSTOMIZE_RESOURCE"),
])
def test_violations_are_errors(path, mutate, rule):
    files = _edit(_rendered().files, path, mutate)
    report = validate_manifests(files, namespace="team-a")
    assert not report["passed"]
    assert ("error", rule) in _rules(report), sorted(_rules(report))


def test_missing_pvc_reference_and_broken_yaml():
    files = dict(_rendered().files)
    pvc = next(p for p in files if p.startswith("openshift/storage/"))
    del files[pvc]
    files["openshift/workloads/broken.yaml"] = "kind: [unclosed"
    rules = _rules(validate_manifests(files, namespace="team-a"))
    assert ("error", "REF_PVC") in rules and ("error", "SCHEMA_YAML") in rules
    assert ("error", "KUSTOMIZE_RESOURCE") in rules


def test_kubeconform_adapter_simulated_runner():
    """Simulated runner only: no kubeconform binary is exercised here (integration-pending)."""
    files = _rendered().files
    seen = {}

    def runner(argv, timeout):
        seen["argv"] = argv
        invalid = next(a for a in argv if a.replace("\\", "/").endswith("workloads/app-deployment.yaml"))
        return 1, json.dumps({"resources": [{"filename": invalid, "kind": "Deployment", "name": "app",
                                             "status": "statusInvalid", "msg": "spec.replicas: expected integer"}],
                              "summary": {"valid": 9, "invalid": 1}}), ""

    report = validate_manifests(files, namespace="team-a", runner=runner, kubeconform={
        "executable": "/opt/kubeconform", "schema_location": "/schemas/{{ .ResourceKind }}.json"})
    assert seen["argv"][:5] == ["/opt/kubeconform", "-strict", "-summary", "-output", "json"]
    assert "-schema-location" in seen["argv"] and not any("kustomization" in a for a in seen["argv"])
    assert report["schema"]["engines"] == ["cmp-schema/1", "kubeconform"]
    assert report["schema"]["kubeconform"]["status"] == "failed" and not report["passed"]
    kc = [i for i in report["schema"]["issues"] if i["rule"] == "KUBECONFORM"]
    assert kc and kc[0]["file"] == "openshift/workloads/app-deployment.yaml"

    def broken(argv, timeout):
        raise FileNotFoundError(argv[0])

    down = validate_manifests(files, namespace="team-a", runner=broken, kubeconform={"executable": "/missing"})
    assert ("error", "KUBECONFORM_UNAVAILABLE") in _rules(down) and not down["passed"]


# --------------------------------------------------------------------------------- package
def _package_input(**over):
    r = _rendered()
    base = dict(
        name="legacy", migration={"id": "m1", "name": "legacy", "state": "VALIDATED", "plan_revision": 1,
                                  "snapshot_version": 1, "target": {"namespace": "team-a"}},
        manifest_version=1, manifest_digest=r.digest, created_at="2026-12-24T10:00:00+00:00", files=r.files,
        validation=validate_manifests(r.files, namespace="team-a"), adm={"schema_version": "adm/v1"},
        source={"compose_files": [{"path": "docker-compose.yml", "sha256": "ab" * 32}]},
        environment={"app": [{"name": "UPSTREAM_URL", "sensitive": False, "value": "http://upstream:9000"}]},
        provenance=[], images=[{"service": "app", "name": "app", "kind": "Deployment", "source_image": "myorg/app",
                                "target_image": "quay.internal/team/app"}], findings=[], approval=None)
    base.update(over)
    return PackageInput(**base)


def _members(blob):
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        return {m.name: (m, tar.extractfile(m).read().decode() if m.isfile() else None) for m in tar.getmembers()}


def test_package_layout_is_deterministic_and_secret_free():
    a, da, _ = build_package(_package_input())
    b, db_, _ = build_package(_package_input())
    assert a == b and da == db_
    members = _members(a)
    root = "migration-package-legacy-v1"
    for p in ("README.md", "SHA256SUMS", "migration-metadata.json", "openshift/kustomization.yaml",
              "source/source-metadata.json", "source/compose/README.md", "source/environment/app.json",
              "adm/application-model.json", "adm/provenance.json", "images/image-inventory.json",
              "images/transfer-manifest.json", "validation/schema-report.json", "validation/security-report.json",
              "validation/compatibility-report.json", "scripts/01-preflight.sh", "scripts/06-rollback.sh"):
        assert f"{root}/{p}" in members, p
    assert members[f"{root}/scripts/04-deploy.sh"][0].mode == 0o755
    text = "".join(c for _, c in members.values() if c)
    assert "s3cr3t-value" not in text and PLACEHOLDER in text
    assert "NOT APPROVED" in members[f"{root}/README.md"][1]
    for line in members[f"{root}/SHA256SUMS"][1].splitlines():  # covers every file, matches content
        digest, path = line.split("  ", 1)
        assert hashlib.sha256(members[f"{root}/{path}"][1].encode()).hexdigest() == digest
    transfer = json.loads(members[f"{root}/images/transfer-manifest.json"][1])
    assert transfer["images"][0]["copy_required"] is True
    assert "skopeo copy" in members[f"{root}/scripts/02-transfer-images.sh"][1]
    assert "app-secret" in members[f"{root}/scripts/01-preflight.sh"][1]
    assert 'CONFIRM:-}" = "yes"' in members[f"{root}/scripts/04-deploy.sh"][1]
    assert "DELETE_PVCS" in members[f"{root}/scripts/06-rollback.sh"][1]

    approved = build_package(_package_input(approval={"decision": "approved", "digest": _rendered().digest,
                                                      "decided_by": "rev", "decided_at": "2026-12-24"}))[0]
    assert "APPROVED by rev" in _members(approved)[f"{root}/README.md"][1]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not available")
def test_package_scripts_are_valid_bash():
    members = _members(build_package(_package_input())[0])
    for name, (_, content) in members.items():
        if name.endswith(".sh"):
            proc = subprocess.run(["bash", "-n"], input=content, text=True, capture_output=True, check=False)
            assert proc.returncode == 0, f"{name}: {proc.stderr}"


# ------------------------------------------------------------------------------------- API
def _to_manifests(client, demo):  # noqa: F811
    eng, admin, pid, inv = demo["eng"], demo["admin"], demo["project"]["id"], demo["inv"]
    api = "/api/v1"
    m = client.post(f"{api}/projects/{pid}/migrations", headers=eng,
                    json={"name": "demo to OCP", "invocation_id": inv["id"], "target_namespace": "demo"}).json()
    client.post(f"{api}/compose-invocations/{inv['id']}/analyze", headers=eng)
    reviewer = make_user(client, admin, "reviewer3", "reviewer")
    client.post(f"{api}/projects/{pid}/members", headers=eng,
                json={"user_id": client.get(f"{api}/auth/me", headers=reviewer).json()["id"], "role": "reviewer"})
    client.post(f"{api}/projects/{pid}/environment/approve", headers=reviewer,
                json={"acknowledge_findings": True, "reason": "reviewed"})
    client.post(f"{api}/migrations/{m['id']}/refresh", headers=eng)
    client.post(f"{api}/migrations/{m['id']}/plan", headers=eng, json={"registry_mappings": [
        {"source_prefix": "registry.internal:5000", "target_prefix": "quay.internal/demo"}]})
    assert client.post(f"{api}/migrations/{m['id']}/generate", headers=eng).json()["state"] == "MANIFESTS_GENERATED"
    return m["id"], reviewer


def test_validation_approval_and_package_api(client, demo):  # noqa: F811
    eng, admin, pid = demo["eng"], demo["admin"], demo["project"]["id"]
    api = "/api/v1"
    mid, reviewer = _to_manifests(client, demo)

    assert client.get(f"{api}/migrations/{mid}/package", headers=eng).status_code == 409  # not validated
    assert client.post(f"{api}/migrations/{mid}/submit", headers=eng, json={}).status_code == 409  # not validated

    v = client.post(f"{api}/migrations/{mid}/validate", headers=eng)
    assert v.status_code == 200, v.text
    body = v.json()
    assert body["report"]["passed"], body["report"]["schema"]["issues"] + body["report"]["security"]["issues"]
    assert body["state"] == "VALIDATED"
    assert client.post(f"{api}/migrations/{mid}/validate", headers=reviewer).status_code == 403  # no write
    rep = client.get(f"{api}/migrations/{mid}/manifests/1/validation", headers=eng).json()
    assert rep["report"] == body["report"]
    m = client.get(f"{api}/migrations/{mid}", headers=eng).json()
    assert m["latest_validation"]["passed"] and next(g for g in m["gates"] if g["state"] == "VALIDATED")["ok"]

    # Submit -> reviewer rejects -> VALIDATED; the engineer cannot decide.
    s = client.post(f"{api}/migrations/{mid}/submit", headers=eng, json={"comment": "ready"}).json()
    assert s["state"] == "AWAITING_APPROVAL" and s["approval"]["submitted_by"] == "engineer"
    assert "submitted_by_id" not in s["approval"]
    assert client.post(f"{api}/migrations/{mid}/approve", headers=eng, json={"reason": "self"}).status_code == 403
    rj = client.post(f"{api}/migrations/{mid}/reject", headers=reviewer, json={"reason": "set memory limits"}).json()
    assert rj["state"] == "VALIDATED" and rj["approval"]["decision"] == "rejected"

    # Four-eyes: the submitter (admin holds every permission) cannot approve their own request.
    client.post(f"{api}/migrations/{mid}/submit", headers=admin, json={})
    sod = client.post(f"{api}/migrations/{mid}/approve", headers=admin, json={"reason": "looks fine"})
    assert sod.status_code == 403 and sod.json()["error"]["code"] == "separation_of_duties"
    ok = client.post(f"{api}/migrations/{mid}/approve", headers=reviewer, json={"reason": "reviewed manifests v1"})
    assert ok.status_code == 200, ok.text
    approved = ok.json()
    assert approved["state"] == "APPROVED" and approved["approval"]["decided_by"] == "reviewer3"

    # Approved migrations are frozen: no plan edits, no regeneration.
    plan = client.get(f"{api}/migrations/{mid}/plan", headers=eng).json()["plan"]
    assert client.put(f"{api}/migrations/{mid}/plan", headers=eng, json={"plan": plan}).status_code == 409
    assert client.post(f"{api}/migrations/{mid}/generate", headers=eng).status_code == 409

    # Package: deterministic, approved, no plaintext secrets, SHA256 header matches.
    r1 = client.get(f"{api}/migrations/{mid}/package", headers=eng)
    r2 = client.get(f"{api}/migrations/{mid}/package", headers=eng)
    assert r1.status_code == 200 and r1.content == r2.content
    assert r1.headers["content-type"] == "application/gzip"
    assert "migration-package-demo-to-ocp-v1.tar.gz" in r1.headers["content-disposition"]
    assert hashlib.sha256(r1.content).hexdigest() == r1.headers["x-package-sha256"]
    members = _members(r1.content)
    text = "".join(c for _, c in members.values() if c)
    assert not [s for s in PLAINTEXT_SECRETS if s in text]
    root = "migration-package-demo-to-ocp-v1"
    assert "APPROVED by reviewer3" in members[f"{root}/README.md"][1]
    env = json.loads(members[f"{root}/source/environment/api.json"][1])
    secret_entry = next(e for e in env if e["name"] == "API_SECRET_KEY")
    assert secret_entry["sensitive"] and secret_entry["value"] is None and secret_entry["target"] == "secret"
    assert json.loads(members[f"{root}/package-info.json"][1])["approval"]["decision"] == "approved"

    audit = {a["action"] for a in client.get(f"{api}/projects/{pid}/audit", headers=admin).json()["items"]}
    assert {"migration.validate", "migration.submit", "migration.reject", "migration.approve",
            "migration.package.download"} <= audit


def test_pending_approval_is_withdrawn_when_evidence_changes(client, demo, monkeypatch):  # noqa: F811
    eng = demo["eng"]
    api = "/api/v1"
    mid, reviewer = _to_manifests(client, demo)
    client.post(f"{api}/migrations/{mid}/validate", headers=eng)
    client.post(f"{api}/migrations/{mid}/submit", headers=eng, json={})
    plan = client.get(f"{api}/migrations/{mid}/plan", headers=eng).json()["plan"]
    plan["services"]["api"]["replicas"] = 3
    assert client.put(f"{api}/migrations/{mid}/plan", headers=eng, json={"plan": plan}).json()["state"] == "PLAN_READY"
    m = client.get(f"{api}/migrations/{mid}", headers=eng).json()
    assert m["approval"]["decision"] == "withdrawn"
    assert client.post(f"{api}/migrations/{mid}/approve", headers=reviewer, json={"reason": "late"}).status_code == 409

    # A failing re-validation regresses VALIDATED -> MANIFESTS_GENERATED.
    client.post(f"{api}/migrations/{mid}/generate", headers=eng)
    assert client.post(f"{api}/migrations/{mid}/validate", headers=eng).json()["state"] == "VALIDATED"
    import app.services.migrations as svc
    original = svc.validate_manifests

    def failing(files, **kw):
        files = copy.deepcopy(files)
        path = "openshift/workloads/api-deployment.yaml"
        files[path] = files[path].replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true")
        return original(files, **kw)

    monkeypatch.setattr(svc, "validate_manifests", failing)
    res = client.post(f"{api}/migrations/{mid}/validate", headers=eng).json()
    assert res["state"] == "MANIFESTS_GENERATED" and not res["report"]["passed"]

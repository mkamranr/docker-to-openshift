"""Declared vs observed runtime comparison and baseline selection (spec §5.8)."""

from __future__ import annotations

import json

from app.adm.builder import ADMBuilder
from app.analysis.runtime_compare import compare_service
from app.compose.resolver import InvocationSpec, resolve_invocation
from app.core.redaction import fingerprint

from .conftest import FIXTURES, make_fs
from .test_adm import KEY, MemorySink
from .test_api import ADMIN_PW, DEMO_FILES, client, demo, login, make_user  # noqa: F401  (fixtures)

PLAINTEXT = ("runtime-fixture-secret", "demo-fixture-not-a-real-secret", "demo-fixture-pass", "api:pw@")


def _import_inspect(client, headers, pid):
    for kind, name in (("container", "containers.json"), ("image", "images.json")):
        r = client.post(f"/api/v1/projects/{pid}/inspect-import", headers=headers,
                        files=[("file", (name, (FIXTURES / "inspect" / name).read_bytes(), "application/json"))],
                        data={"kind": kind, "source_host": "docker01"})
        assert r.status_code == 201, r.text


def test_runtime_comparison_api(client, demo):  # noqa: F811
    pid, inv_id, eng = demo["project"]["id"], demo["inv"]["id"], demo["eng"]
    empty = client.get(f"/api/v1/compose-invocations/{inv_id}/runtime-comparison", headers=eng).json()
    assert all(not s["has_runtime_evidence"] and not s["baseline_required"] for s in empty["services"])

    _import_inspect(client, eng, pid)
    r = client.get(f"/api/v1/compose-invocations/{inv_id}/runtime-comparison", headers=eng)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["compose_project"] == "demo"
    for secret in PLAINTEXT:
        assert secret not in r.text
    api = next(s for s in body["services"] if s["service"] == "api")
    assert api["has_differences"] and api["baseline_required"] and api["baseline"] is None
    row = api["containers"][0]
    assert row["container"] == "demo-api-1"
    diffs = {d["attribute"]: d for d in row["differences"]}
    assert diffs["environment.API_SECRET_KEY"] == {
        "attribute": "environment.API_SECRET_KEY", "declared": "********", "observed": "********",
        "status": "differs", "sensitive": True, "note": "compared by fingerprint"}
    assert diffs["environment.DATABASE_URL"]["status"] == "differs"
    assert diffs["environment.PATH"]["status"] == "runtime_only" and "image default" in diffs["environment.PATH"]["note"]
    assert diffs["environment.APP_MODE"]["status"] == "declared_only"
    assert diffs["ports"]["declared"] == ["8080:8080/tcp", "8443:8443/tcp"] and diffs["ports"]["status"] == "differs"
    assert diffs["healthcheck"]["status"] == "runtime_only"
    assert diffs["mounts./app/conf"]["status"] == "runtime_only"
    assert diffs["restart"]["observed"] == "unless-stopped"
    assert diffs["user"]["observed"] == "1001"
    assert diffs["memory_limit"]["status"] == "runtime_only"
    assert {"image", "networks", "environment.APP_PORT", "environment.DATABASE_HOST"} <= set(row["matching_attributes"])

    # Validation flags the undecided baseline as a (non-blocking) review item.
    report = client.post(f"/api/v1/projects/{pid}/environment/validate", headers=demo["admin"]).json()
    codes = [f["code"] for r in report["invocations"] for f in r["review"]]
    assert "RUNTIME_BASELINE_UNDECIDED" in codes and report["valid"] is True

    bad = client.put(f"/api/v1/compose-invocations/{inv_id}/baselines/api", headers=eng,
                     json={"baseline": "whatever", "reason": "x"})
    assert bad.status_code == 422
    assert client.put(f"/api/v1/compose-invocations/{inv_id}/baselines/nope", headers=eng,
                      json={"baseline": "runtime", "reason": "running config is authoritative"}).status_code == 404
    viewer = make_user(client, demo["admin"], "viewer2", "viewer")
    assert client.put(f"/api/v1/compose-invocations/{inv_id}/baselines/api", headers=viewer,
                      json={"baseline": "runtime", "reason": "x" * 5}).status_code == 403
    ok = client.put(f"/api/v1/compose-invocations/{inv_id}/baselines/api", headers=eng,
                    json={"baseline": "runtime", "reason": "production runs the hot-fixed config"})
    assert ok.status_code == 200 and ok.json()["baseline"] == "runtime"
    api = next(s for s in client.get(f"/api/v1/compose-invocations/{inv_id}/runtime-comparison",
                                     headers=eng).json()["services"] if s["service"] == "api")
    assert api["baseline"]["selected_by"] == "engineer" and not api["baseline_required"]
    report = client.post(f"/api/v1/projects/{pid}/environment/validate", headers=demo["admin"]).json()
    assert "RUNTIME_BASELINE_UNDECIDED" not in [f["code"] for r in report["invocations"] for f in r["review"]]
    audit = client.get(f"/api/v1/projects/{pid}/audit", headers=demo["admin"]).json()["items"]
    assert any(a["action"] == "runtime.baseline" for a in audit)


def test_mixed_sensitivity_compared_by_fingerprint():
    fs = make_fs({"docker-compose.yml": """
        services:
          app:
            image: app:1
            environment:
              TOKEN_HINT: plain-value
              SAME: "1"
    """})
    spec = InvocationSpec(compose_files=["docker-compose.yml"])
    svc = ADMBuilder(MemorySink(), KEY).build(resolve_invocation(fs, spec), fs, spec).services["app"]
    # Runtime classifies TOKEN_HINT as sensitive (fingerprint only); declared side is plaintext.
    container = {"env": {"TOKEN_HINT": {"value": None, "is_sensitive": True, "fingerprint": fingerprint("plain-value", KEY)},
                         "SAME": {"value": "1"}}}
    diffs = {d["attribute"]: d for d in compare_service(svc, container, project=None, fp_key=KEY)}
    assert diffs["environment.TOKEN_HINT"]["status"] == "match"
    assert diffs["environment.TOKEN_HINT"]["declared"] == "********"
    assert diffs["environment.SAME"]["status"] == "match"
    container["env"]["TOKEN_HINT"]["fingerprint"] = fingerprint("other", KEY)
    diffs = {d["attribute"]: d for d in compare_service(svc, container, project=None, fp_key=KEY)}
    assert diffs["environment.TOKEN_HINT"]["status"] == "differs"
    assert "plain-value" not in json.dumps(diffs)


def test_named_volume_prefix_and_network_prefix_normalised():
    fs = make_fs({"docker-compose.yml": """
        services:
          db:
            image: postgres:16
            volumes: [data:/var/lib/postgresql/data]
            networks: [backend]
        networks: {backend: {}}
        volumes: {data: {}}
    """})
    spec = InvocationSpec(compose_files=["docker-compose.yml"], project_name="shop")
    svc = ADMBuilder(MemorySink(), KEY).build(resolve_invocation(fs, spec), fs, spec).services["db"]
    container = {"image_reference": "postgres:16", "networks": {"shop_backend": []},
                 "mounts": [{"type": "volume", "source": "shop_data", "target": "/var/lib/postgresql/data"}]}
    diffs = {d["attribute"]: d for d in compare_service(svc, container, project="shop", fp_key=KEY)}
    assert diffs["mounts./var/lib/postgresql/data"]["status"] == "match"
    assert diffs["networks"]["status"] == "match"
    assert diffs["image"]["status"] == "match"

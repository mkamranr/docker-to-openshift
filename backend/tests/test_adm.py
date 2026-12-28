from __future__ import annotations

import json

from app.adm.builder import ADMBuilder, parse_port, parse_volume
from app.adm.runtime import (
    compare_image_reference,
    parse_config_files_label,
    parse_container_inspect,
    parse_image_inspect,
)
from app.adm.schema import ApplicationModel
from app.compose.resolver import InvocationSpec, resolve_invocation

from .conftest import FIXTURES

KEY = b"test-fingerprint-key"
DEMO_FILES = ["docker-compose.yml", "docker-compose.database.yml", "docker-compose.override.yml"]


class MemorySink:
    def __init__(self):
        self.store: dict[str, str] = {}

    def __call__(self, context: str, value: str) -> str:
        ref = f"secret://{len(self.store)}"
        self.store[ref] = value
        return ref


def build_demo(demo_fs):
    spec = InvocationSpec(compose_files=DEMO_FILES)
    sink = MemorySink()
    model = ADMBuilder(sink, KEY).build(resolve_invocation(demo_fs, spec), demo_fs, spec, project_id="p1")
    return model, sink


def test_adm_has_no_plaintext_secrets(demo_fs):
    model, sink = build_demo(demo_fs)
    dumped = model.model_dump_json()
    for secret in sink.store.values():
        assert secret not in dumped
    for needle in ("demo-fixture-not-a-real-secret", "demo-fixture-pass", "demo-fixture-password", "demo-fixture-token"):
        assert needle not in dumped
    pw = model.services["db"].environment["POSTGRES_PASSWORD"]
    d = pw.definitions[pw.effective_index]
    assert d.secret_ref in sink.store and d.fingerprint.startswith("hmac-sha256:")
    assert d.source_file == "database/.env" and d.source_line == 2


def test_adm_round_trip_and_structure(demo_fs):
    model, _ = build_demo(demo_fs)
    restored = ApplicationModel.model_validate_json(model.model_dump_json())
    assert restored == model
    assert restored.schema_version == "adm/v1"
    inv = restored.invocation
    assert [f.path for f in inv.compose_files] == DEMO_FILES
    assert all(f.sha256 for f in inv.compose_files)
    assert "REGISTRY" in inv.interpolation_environment
    api = restored.services["api"]
    assert api.image.declared_reference == "registry.internal:5000/demo-api:1.4.2"
    assert [p.target for p in api.ports] == [8080, 8443]
    assert api.depends_on[0].service == "db"
    env = api.environment["DATABASE_HOST"]
    assert env.definitions[env.effective_index].resolved_value == "db"
    assert [d.source_file for d in env.definitions] == ["api/.env", "docker-compose.yml"]
    db = restored.services["db"]
    assert db.volumes[0].type == "volume" and db.volumes[0].target == "/var/lib/postgresql/data"
    assert {f.code for f in restored.findings} >= {"INTERP_UNSET", "ENV_UNRESOLVED"}


def test_port_and_volume_parsing():
    p = parse_port("127.0.0.1:8080:80/udp")
    assert (p.host_ip, p.published, p.target, p.protocol) == ("127.0.0.1", "8080", 80, "udp")
    assert parse_port("3000").target == 3000 and parse_port("3000").published is None
    assert parse_volume("./conf:/etc/conf:ro").type == "bind"
    assert parse_volume("./conf:/etc/conf:ro").read_only
    assert parse_volume("data:/data").type == "volume"
    assert parse_volume("/cache").type == "anonymous"


def test_config_files_label_parsing():
    assert parse_config_files_label(" /a/x.yml,y.yml,, /a/x.yml ", "/a") == ["/a/x.yml", "/a/y.yml"]
    assert parse_config_files_label(None, "/a") == []


def test_container_inspect_import_redacts_and_reads_labels():
    data = json.loads((FIXTURES / "inspect" / "containers.json").read_text())
    sink = MemorySink()
    containers = parse_container_inspect(data, fingerprint_key=KEY, source_host="docker01", secret_sink=sink)
    api, cache = containers
    assert api.name == "demo-api-1" and api.state == "running"
    assert api.compose_project == "demo" and api.compose_service == "api"
    assert api.compose_config_files == [
        "/srv/demo/docker-compose.yml", "/srv/demo/docker-compose.database.yml", "/srv/demo/docker-compose.override.yml",
    ]
    assert api.env["API_SECRET_KEY"].value is None and api.env["API_SECRET_KEY"].is_sensitive
    assert api.env["DATABASE_URL"].value is None
    assert api.env["APP_PORT"].value == "8080"
    assert "runtime-fixture-secret" not in api.model_dump_json()
    assert api.networks == {"demo_default": ["demo-api-1", "api"]}
    assert api.ports[0].published == "8080" and api.ports[0].target == 8080
    assert api.mounts[0].read_only and api.mounts[0].type == "bind"
    assert cache.compose_project is None and cache.privileged and cache.state == "exited"


def test_declared_vs_runtime_image_comparison():
    containers = parse_container_inspect(
        json.loads((FIXTURES / "inspect" / "containers.json").read_text()), fingerprint_key=KEY
    )
    images = parse_image_inspect(json.loads((FIXTURES / "inspect" / "images.json").read_text()))
    ok = compare_image_reference("registry.internal:5000/demo-api:1.4.2", containers[0], images)
    assert ok.matches_declared is True and ok.repo_digests
    bad = compare_image_reference("registry.internal:5000/demo-api:1.5.0", containers[0], images)
    assert bad.matches_declared is False
    assert bad.observed_image_id.startswith("sha256:1111")
    # Short Docker Hub names normalize.
    assert compare_image_reference("docker.io/library/redis", containers[1], []).matches_declared is False
    assert compare_image_reference("docker.io/library/redis:7", containers[1], []).matches_declared is True

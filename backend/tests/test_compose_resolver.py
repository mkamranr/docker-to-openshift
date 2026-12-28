"""Compose resolution tests, including the spec's mandatory regression cases."""

from __future__ import annotations

from app.compose.resolver import InvocationSpec, compose_config_command, resolve_invocation

from .conftest import make_fs

DEMO_FILES = ["docker-compose.yml", "docker-compose.database.yml", "docker-compose.override.yml"]


def codes(result):
    return [f.code for f in result.findings]


# --------------------------------------------------------------- spec §24.3
def test_required_environment_regression_spec_24_3():
    fs = make_fs(
        {
            "docker-compose.yml": """
                services:
                  api:
                    image: api:1
                    env_file:
                      - ./api/.env

                  worker:
                    image: worker:1
                    env_file:
                      - ./worker/.env
            """,
            "api/.env": "DATABASE_HOST=api-db\nAPP_PORT=8080\n",
            "worker/.env": "DATABASE_HOST=worker-db\nAPP_PORT=9090\n",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["docker-compose.yml"]))
    api, worker = r.services["api"], r.services["worker"]
    assert api.env_values() == {"DATABASE_HOST": "api-db", "APP_PORT": "8080"}
    assert worker.env_values() == {"DATABASE_HOST": "worker-db", "APP_PORT": "9090"}
    assert api.environment["DATABASE_HOST"].effective.source_file == "api/.env"
    assert worker.environment["DATABASE_HOST"].effective.source_file == "worker/.env"
    assert api.environment["APP_PORT"].effective.source_line == 2
    # Nothing is a conflict: different services.
    assert not [f for f in r.findings if f.severity in ("high", "critical")]


# ----------------------------------------------------------- spec §5.2 example
def test_spec_5_2_example_compose_environment_overrides_env_file():
    fs = make_fs(
        {
            "a.yml": """
                services:
                  backend:
                    image: payment-backend:1.0
                    env_file:
                      - ./backend/.env
                    environment:
                      APP_PORT: "8080"
                      DATABASE_HOST: mongo
            """,
            "b.yml": """
                services:
                  reporting:
                    image: payment-reporting:1.0
                    env_file:
                      - ./reporting/.env
                    environment:
                      APP_PORT: "9090"
                      DATABASE_HOST: reporting-db.internal
            """,
            "backend/.env": "APP_MODE=production\nDATABASE_HOST=backend-db.internal\nAPP_PORT=8080\n",
            "reporting/.env": "APP_MODE=production\nDATABASE_HOST=reporting-db.internal\nAPP_PORT=9090\n",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["a.yml", "b.yml"]))
    assert r.services["backend"].env_values() == {
        "APP_MODE": "production", "APP_PORT": "8080", "DATABASE_HOST": "mongo",
    }
    assert r.services["reporting"].env_values() == {
        "APP_MODE": "production", "APP_PORT": "9090", "DATABASE_HOST": "reporting-db.internal",
    }
    dh = r.services["backend"].environment["DATABASE_HOST"]
    assert dh.effective.source_type == "compose_environment"
    assert dh.effective.source_file == "a.yml" and dh.effective.source_line == 8
    assert [(c.source_file, c.resolved_value) for c in dh.overridden] == [("backend/.env", "backend-db.internal")]
    assert dh.effective.precedence > dh.overridden[0].precedence


# --------------------------------------------------------------- demo project
def test_demo_project_full_resolution(demo_fs):
    r = resolve_invocation(demo_fs, InvocationSpec(compose_files=DEMO_FILES))
    assert r.project_name == "demo"
    assert set(r.services) == {"api", "worker", "db"}
    api, worker, db = r.services["api"], r.services["worker"], r.services["db"]

    # Interpolation from .env applies to the image reference ...
    assert api.image == "registry.internal:5000/demo-api:1.4.2"
    # ... but .env interpolation variables are NOT injected into containers.
    assert "REGISTRY" not in api.environment and "API_TAG" not in worker.environment

    # Repeated names stay service-scoped.
    assert api.environment["DATABASE_HOST"].value == "db"
    assert worker.environment["DATABASE_HOST"].value == "worker-db.internal"
    assert api.environment["APP_PORT"].value == "8080"
    assert worker.environment["APP_PORT"].value == "9090"
    assert "POSTGRES_PASSWORD" in db.environment and "POSTGRES_PASSWORD" not in api.environment

    # Override file wins for LOG_LEVEL; history retained.
    ll = api.environment["LOG_LEVEL"]
    assert ll.value == "debug"
    assert ll.effective.source_file == "docker-compose.override.yml"
    assert [c.resolved_value for c in ll.overridden] == ["info"]

    # Bare key in environment resolved from the interpolation environment.
    qn = worker.environment["QUEUE_NAME"]
    assert qn.value == "jobs-default" and qn.effective.raw_value is None
    assert ".env:4" in qn.effective.note

    # Missing variable is reported, not invented.
    ff = worker.environment["FEATURE_FLAG"]
    assert ff.status == "unresolved"
    unset = [f for f in r.findings if f.code == "INTERP_UNSET" and f.variable == "FEATURE_FLAG"]
    assert unset and unset[0].file == "docker-compose.override.yml" and unset[0].line == 10

    # Merge semantics: ports appended, command replaced, provenance tracked.
    assert api.definition["ports"] == ["8080:8080", "8443:8443"]
    assert worker.definition["command"] == ["python", "worker.py", "--concurrency", "4"]
    assert [c.action for c in worker.provenance["command"]] == ["defined", "overridden"]
    assert [c.action for c in api.provenance["ports"]] == ["defined", "merged"]
    assert api.defined_in == ["docker-compose.yml", "docker-compose.override.yml"]
    assert db.defined_in == ["docker-compose.database.yml"]
    assert "db-data" in r.top_level["volumes"]

    # Secrets are classified.
    assert api.environment["API_SECRET_KEY"].is_sensitive
    assert api.environment["DATABASE_URL"].is_sensitive
    assert db.environment["POSTGRES_PASSWORD"].is_sensitive
    assert worker.environment["WORKER_TOKEN"].is_sensitive
    assert not api.environment["APP_MODE"].is_sensitive

    assert set(r.files_read) >= {".env", "api/.env", "worker/.env", "database/.env", *DEMO_FILES}


def test_file_order_matters(demo_fs):
    reordered = ["docker-compose.override.yml", "docker-compose.yml", "docker-compose.database.yml"]
    r = resolve_invocation(demo_fs, InvocationSpec(compose_files=reordered))
    # Base file now comes last, so its LOG_LEVEL wins.
    assert r.services["api"].environment["LOG_LEVEL"].value == "info"
    assert r.services["worker"].definition["command"] == ["python", "worker.py"]


def test_invocation_override_and_explicit_env_file(demo_fs):
    spec = InvocationSpec(
        compose_files=DEMO_FILES, env_files=[".env"], overrides={"FEATURE_FLAG": "on", "API_TAG": "9.9"}
    )
    r = resolve_invocation(demo_fs, spec)
    assert r.services["worker"].environment["FEATURE_FLAG"].value == "on"
    assert r.services["api"].image == "registry.internal:5000/demo-api:9.9"
    tag = r.interpolation_env["API_TAG"]
    assert tag.effective.source_type == "invocation_override"
    assert [c.source_file for c in tag.overridden] == [".env"]


def test_missing_explicit_env_file_reported(demo_fs):
    r = resolve_invocation(demo_fs, InvocationSpec(compose_files=DEMO_FILES, env_files=["prod.env"]))
    assert "ENV_FILE_MISSING" in codes(r)
    # Without .env, defaults are used rather than invented values.
    assert r.services["api"].image == "registry.local/demo-api:latest"


# ------------------------------------------------------------ other fixtures
def test_multiple_env_files_later_wins_and_optional_missing():
    fs = make_fs(
        {
            "compose.yml": """
                services:
                  app:
                    image: app:1
                    env_file:
                      - common.env
                      - path: local.env
                        required: false
                      - app.env
            """,
            "common.env": "A=common\nB=common\n",
            "app.env": "B=app\n",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    app = r.services["app"]
    assert app.env_values() == {"A": "common", "B": "app"}
    assert "ENV_FILE_OPTIONAL_MISSING" in codes(r)
    assert "ENV_FILE_MISSING" not in codes(r)


def test_required_env_file_missing_is_high_finding():
    fs = make_fs({"compose.yml": "services:\n  app:\n    image: app:1\n    env_file: nope.env\n"})
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    f = [x for x in r.findings if x.code == "ENV_FILE_MISSING"][0]
    assert f.severity == "high" and f.service == "app" and f.line == 4


def test_paths_relative_to_project_directory_not_override_file():
    fs = make_fs(
        {
            "base/compose.yml": "services:\n  app:\n    image: app:1\n",
            "overrides/extra.yml": "services:\n  app:\n    env_file: ./app.env\n",
            "base/app.env": "WHERE=project-dir\n",
            "overrides/app.env": "WHERE=override-dir\n",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["base/compose.yml", "overrides/extra.yml"]))
    assert r.services["app"].environment["WHERE"].value == "project-dir"
    r2 = resolve_invocation(
        fs, InvocationSpec(compose_files=["base/compose.yml", "overrides/extra.yml"], project_directory="overrides")
    )
    assert r2.services["app"].environment["WHERE"].value == "override-dir"


def test_env_file_path_traversal_blocked():
    fs = make_fs({"p/compose.yml": "services:\n  app:\n    image: a:1\n    env_file: ../../etc/passwd\n"})
    r = resolve_invocation(fs, InvocationSpec(compose_files=["p/compose.yml"]))
    assert "ENV_FILE_OUTSIDE_ROOT" in codes(r)


def test_profiles():
    fs = make_fs(
        {
            "compose.yml": """
                services:
                  app:
                    image: app:1
                  debug:
                    image: debug:1
                    profiles: [debug]
            """,
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    assert r.services["app"].enabled and not r.services["debug"].enabled
    r2 = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"], profiles=["debug"]))
    assert r2.services["debug"].enabled


def test_required_interpolation_and_empty_values():
    fs = make_fs(
        {
            "compose.yml": """
                services:
                  app:
                    image: "app:${TAG:?TAG must be set}"
                    environment:
                      EMPTY: ""
                      LIST_EMPTY:
            """,
            ".env": "",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    req = [f for f in r.findings if f.code == "INTERP_REQUIRED"]
    assert req and "TAG must be set" in req[0].message
    env = r.services["app"].environment
    assert env["EMPTY"].status == "empty" and env["EMPTY"].value == ""
    assert env["LIST_EMPTY"].status == "unresolved"


def test_bare_environment_key_unresolved_does_not_hide_env_file_value():
    fs = make_fs(
        {
            "compose.yml": "services:\n  app:\n    image: a:1\n    env_file: a.env\n    environment:\n      - X\n",
            "a.env": "X=from-file\n",
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    x = r.services["app"].environment["X"]
    assert x.value == "from-file" and x.status == "needs_review"


def test_build_sections():
    fs = make_fs(
        {
            "compose.yml": """
                services:
                  built:
                    build: ./src
                  both:
                    build: ./src
                    image: corp/both:3
            """,
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    by_code = {f.code: f for f in r.findings}
    assert by_code["BUILD_WITHOUT_IMAGE"].service == "built"
    assert by_code["BUILD_WITH_IMAGE"].service == "both"
    assert r.services["both"].image == "corp/both:3"


def test_reset_and_override_tags_and_keyed_merges():
    fs = make_fs(
        {
            "a.yml": """
                services:
                  app:
                    image: a:1
                    ports: ["80:80", "443:443"]
                    volumes:
                      - data:/data
                      - ./conf:/etc/app
                    environment:
                      KEEP: "1"
                      DROP: "2"
                    labels: [team=a]
            """,
            "b.yml": """
                services:
                  app:
                    ports: !reset []
                    volumes:
                      - other:/data
                    environment:
                      DROP: !reset null
                    labels: !override
                      team: b
            """,
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["a.yml", "b.yml"]))
    app = r.services["app"]
    assert "ports" not in app.definition
    assert app.definition["volumes"] == ["other:/data", "./conf:/etc/app"]
    assert app.env_values() == {"KEEP": "1"}
    assert app.definition["labels"] == {"team": "b"}
    assert [c.action for c in app.provenance["ports"]] == ["defined", "reset"]


def test_yaml_anchors_and_merge_keys():
    fs = make_fs(
        {
            "compose.yml": """
                x-common: &common
                  restart: always
                  environment:
                    SHARED: "yes"
                services:
                  a:
                    <<: *common
                    image: a:1
                  b:
                    <<: *common
                    image: b:1
                    environment:
                      SHARED: "no"
            """,
        }
    )
    r = resolve_invocation(fs, InvocationSpec(compose_files=["compose.yml"]))
    assert r.services["a"].definition["restart"] == "always"
    assert r.services["a"].environment["SHARED"].value == "yes"
    assert r.services["b"].environment["SHARED"].value == "no"


def test_yaml_1_2_booleans_preserved():
    fs = make_fs({"c.yml": "services:\n  a:\n    image: a:1\n    environment:\n      FLAG: yes\n      ON: true\n"})
    r = resolve_invocation(fs, InvocationSpec(compose_files=["c.yml"]))
    assert r.services["a"].env_values() == {"FLAG": "yes", "ON": "true"}


def test_parse_errors_reported():
    fs = make_fs({"bad.yml": "services:\n  a: [unclosed\n", "notcompose.yml": "- just\n- a list\n"})
    r = resolve_invocation(fs, InvocationSpec(compose_files=["bad.yml", "notcompose.yml", "missing.yml"]))
    assert {"COMPOSE_PARSE_ERROR", "NOT_A_COMPOSE_FILE", "COMPOSE_FILE_MISSING"} <= set(codes(r))


def test_compose_config_command_generated_from_spec():
    spec = InvocationSpec(
        compose_files=["docker-compose.yml", "docker-compose.database.yml"],
        project_directory="/srv/payment",
        env_files=["/srv/payment/.env"],
        profiles=["ops"],
    )
    assert compose_config_command(spec) == [
        "docker", "compose", "--project-directory", "/srv/payment", "--env-file", "/srv/payment/.env",
        "--profile", "ops", "-f", "docker-compose.yml", "-f", "docker-compose.database.yml", "config",
    ]

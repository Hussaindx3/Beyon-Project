"""The free cloud host (HOSTING_OPTIONS.md, section 4): settings, anchor store, Cloudflare Access check, the
one-container image, its Nginx, the laptop-only database tool, the Render blueprint and the page's wording."""
import importlib.util
import re
import time
from pathlib import Path

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.pool import NullPool, StaticPool

from app import access_gate, anchor_store, audit, db
from app.config import Settings, settings

ROOT = Path(__file__).resolve().parent.parent
RENDER = ROOT / "infra" / "render"
TEAM = "ranlab.cloudflareaccess.com"
AUD = "a" * 64
OTHER_AUD = "b" * 64


# --- settings and connections --------------------------------------------------------------------------------

def test_database_url_carries_tls_settings(monkeypatch):
    monkeypatch.setattr(settings, "postgres_sslmode", "verify-full")
    monkeypatch.setattr(settings, "postgres_sslrootcert", "system")
    url = db.make_url("ran_app", "not-a-real-password")
    assert url.query == {"sslmode": "verify-full", "sslrootcert": "system"}
    monkeypatch.setattr(settings, "postgres_sslrootcert", "")
    assert db.make_url("ran_app", "x").query == {"sslmode": "verify-full"}


def test_the_lab_keeps_libpq_default_tls_and_its_pool():
    assert Settings.model_fields["postgres_sslmode"].default == "prefer"
    assert Settings.model_fields["db_pooling"].default is True


def test_idle_connections_are_closed_when_pooling_is_off(monkeypatch):
    monkeypatch.setattr(settings, "db_pooling", True)
    assert db.pool_options(pool_size=2) == {"pool_size": 2}
    monkeypatch.setattr(settings, "db_pooling", False)
    assert db.pool_options(pool_size=2) == {"poolclass": NullPool}


@pytest.mark.parametrize("field, bad", [("postgres_sslmode", "verify-none"), ("anchor_db_host", "a b"),
                                        ("cf_access_team_domain", "evil.example.com"),
                                        ("cf_access_audiences", "not-hex")])
def test_cloud_settings_refuse_malformed_values(monkeypatch, field, bad):
    monkeypatch.setenv(field.upper(), bad)
    with pytest.raises(ValueError):
        Settings()


# --- the anchor store ------------------------------------------------------------------------------------------

@pytest.fixture
def store(monkeypatch):
    """The anchor store on an in-memory SQLite database with a "ran_anchor" schema attached."""
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def attach(connection, _):
        connection.execute("ATTACH DATABASE ':memory:' AS ran_anchor")

    anchor_store.metadata.create_all(engine)
    monkeypatch.setattr(anchor_store, "_engine", engine)
    monkeypatch.setattr(settings, "anchor_db_host", "anchors.example.invalid")
    return engine


def anchor_line(event_id: int) -> str:
    return '{"last_event_id":%d,"last_hash":"%s"}' % (event_id, "f" * 64)


def test_anchors_go_to_the_store_when_it_is_set(store, tmp_path):
    audit.write_anchor_file({"last_event_id": 7, "last_hash": "c" * 64, "event_count": 7})
    assert anchor_store.count() == 1
    assert audit.read_anchor_file() == [{"last_event_id": 7, "last_hash": "c" * 64}]
    assert not Path(settings.audit_anchor_file).exists()              # nothing on the (ephemeral) disk


def test_the_lab_still_uses_its_anchor_file(monkeypatch):
    monkeypatch.setattr(settings, "anchor_db_host", "")
    audit.write_anchor_file({"last_event_id": 3, "last_hash": "d" * 64})
    assert Path(settings.audit_anchor_file).read_text().count("\n") == 1
    assert audit.read_anchor_file() == [{"last_event_id": 3, "last_hash": "d" * 64}]


def test_import_copies_the_lab_anchor_file_in_order_once(store):
    assert anchor_store.import_lines([anchor_line(1), "", anchor_line(5)]) == 2
    assert [a["last_event_id"] for a in audit.read_anchor_file()] == [1, 5]
    with pytest.raises(ValueError, match="already holds"):
        anchor_store.import_lines([anchor_line(9)])
    assert anchor_store.count() == 2


def test_import_refuses_a_damaged_file_and_imports_nothing(store):
    with pytest.raises(ValueError, match="line 2"):
        anchor_store.import_lines([anchor_line(1), "\x00" * 20])
    assert anchor_store.count() == 0


def test_anchor_store_sql_is_insert_only():
    sql = (RENDER / "anchor_store.sql").read_text(encoding="utf-8")
    assert "GRANT SELECT, INSERT ON ran_anchor.chain_anchor TO ran_anchor" in sql
    assert not re.search(r"GRANT[^;]*(UPDATE|DELETE|TRUNCATE|ALL)", sql)
    assert "BEFORE UPDATE OR DELETE" in sql and "BEFORE TRUNCATE" in sql
    assert "PASSWORD '" not in sql.replace("PASSWORD '<", "")        # no password in the file


# --- the Cloudflare Access check -------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def gate(monkeypatch, signing_key):
    monkeypatch.setattr(settings, "cf_access_team_domain", TEAM)
    monkeypatch.setattr(settings, "cf_access_audiences", f"{AUD},{OTHER_AUD}")

    class Keys:
        fail = False

        def get_signing_key_from_jwt(self, token):
            if Keys.fail:
                raise jwt.PyJWKClientError("Cloudflare could not be reached")
            return type("Key", (), {"key": signing_key.public_key()})()

    monkeypatch.setattr(access_gate, "signing_keys", lambda: Keys())
    app = FastAPI()
    app.include_router(access_gate.router)
    return TestClient(app), Keys


def token(key, **changes) -> str:
    now = int(time.time())
    claims = {"iss": f"https://{TEAM}", "aud": [AUD], "iat": now, "exp": now + 300, "email": "student@example.invalid"}
    claims.update(changes)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="RS256")


def ask(client, value=None):
    headers = {} if value is None else {"Cf-Access-Jwt-Assertion": value}
    return client.get("/internal/access-check", headers=headers).status_code


def test_a_valid_access_token_passes(gate, signing_key):
    client, _ = gate
    assert ask(client, token(signing_key)) == 204
    assert ask(client, token(signing_key, aud=[OTHER_AUD])) == 204       # RAN Guard's reports application


@pytest.mark.parametrize("changes", [{"aud": ["c" * 64]}, {"iss": "https://other.cloudflareaccess.com"},
                                     {"exp": int(time.time()) - 600, "iat": int(time.time()) - 900},
                                     {"exp": None}])
def test_tokens_for_another_app_team_or_time_are_refused(gate, signing_key, changes):
    client, _ = gate
    assert ask(client, token(signing_key, **changes)) == 401


def test_a_token_signed_by_anyone_else_is_refused(gate):
    client, _ = gate
    stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert ask(client, token(stranger)) == 401


def test_unsigned_and_shared_secret_tokens_are_refused(gate):
    client, _ = gate
    now = int(time.time())
    claims = {"iss": f"https://{TEAM}", "aud": [AUD], "iat": now, "exp": now + 300}
    assert ask(client, jwt.encode(claims, "x" * 32, algorithm="HS256")) == 401
    assert ask(client, jwt.encode(claims, None, algorithm="none")) == 401


def test_no_token_or_an_oversized_one_is_refused(gate):
    client, _ = gate
    assert ask(client) == 401
    assert ask(client, "x" * 9000) == 401


def test_the_check_fails_closed_when_cloudflare_keys_cannot_be_fetched(gate, signing_key):
    client, keys = gate
    keys.fail = True
    assert ask(client, token(signing_key)) == 401


def test_the_lab_has_no_access_check(monkeypatch):
    monkeypatch.setattr(settings, "cf_access_team_domain", "")
    app = FastAPI()
    app.include_router(access_gate.router)
    assert ask(TestClient(app)) == 404


# --- the one-container image and its Nginx ---------------------------------------------------------------------

def load_run():
    spec = importlib.util.spec_from_file_location("render_run", RENDER / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CLOUD_ENV = {"POSTGRES_HOST": "ep-x.eu-central-1.aws.neon.tech", "POSTGRES_SSLMODE": "verify-full",
             "ANCHOR_DB_HOST": "aws-0-eu-central-1.pooler.supabase.com", "ANCHOR_DB_SSLMODE": "verify-full",
             "CF_ACCESS_TEAM_DOMAIN": TEAM, "CF_ACCESS_AUDIENCES": AUD, "DB_POOLING": "false"}


def test_the_container_refuses_to_start_without_its_safety_settings():
    run = load_run()
    assert run.missing_settings(CLOUD_ENV) == []
    assert run.missing_settings({**CLOUD_ENV, "POSTGRES_SSLMODE": "require"}) == ["POSTGRES_SSLMODE"]
    assert run.missing_settings({k: v for k, v in CLOUD_ENV.items() if k != "CF_ACCESS_AUDIENCES"}) \
        == ["CF_ACCESS_AUDIENCES"]
    assert set(run.missing_settings({})) == set(run.REQUIRED)


def test_only_nginx_listens_outside_and_the_dashboard_gets_no_secrets():
    run = load_run()
    env = {**CLOUD_ENV, "PATH": "/usr/bin", "JWT_SECRET": "s" * 40, "APP_DB_PASSWORD": "p" * 20}
    commands = run.commands(env)
    assert set(commands) == {"nginx", "api", "dashboard", "jobs"}
    api = commands["api"][0]
    assert api[api.index("--host") + 1] == "127.0.0.1"
    assert api[api.index("--forwarded-allow-ips") + 1] == "127.0.0.1"
    dashboard_argv, dashboard_env, _ = commands["dashboard"]
    assert dashboard_argv[dashboard_argv.index("--server.address") + 1] == "127.0.0.1"
    assert "JWT_SECRET" not in dashboard_env and "APP_DB_PASSWORD" not in dashboard_env
    assert dashboard_env["DASHBOARD_ANTIVIRUS"] == "off"


def test_nginx_port_is_a_number_only():
    run = load_run()
    with pytest.raises(ValueError):
        run.nginx_config("80; include /etc/passwd")


NGINX = (RENDER / "nginx.conf").read_text(encoding="utf-8")


def test_every_request_but_the_health_check_needs_an_access_token():
    server = NGINX[NGINX.index("server {"):]
    assert re.search(r"^\s{8}auth_request /_access_check;", server, re.MULTILINE)       # server level
    off = re.findall(r"location ([^{]+)\{[^}]*auth_request off;", server)
    assert [place.strip() for place in off] == ["= /health"]
    assert re.search(r"location = /_access_check \{\s*internal;", server)


def test_only_the_dashboard_reports_and_health_are_served():
    door = NGINX[NGINX.index("map $uri $door"):]
    door = door[:door.index("}")]
    served = re.findall(r'"([^"]+)"\s+0;', door)
    assert served == ["~^/dashboard(/.*)?$", "/guard/reports", "/health"]
    assert re.search(r"default\s+1;", door)
    assert "listen 443" not in NGINX and "/docs" not in NGINX
    assert re.findall(r"server (127\.0\.0\.1:\d+);", NGINX) == ["127.0.0.1:8000", "127.0.0.1:8501"]


def test_the_image_copies_every_dashboard_file_and_no_secret():
    dockerfile = (RENDER / "Dockerfile").read_text(encoding="utf-8")
    lab_dashboard = (ROOT / "frontend" / "dashboard" / "Dockerfile").read_text(encoding="utf-8")
    copied = re.search(r"^COPY ([^\n]+?) /srv/dashboard/$", lab_dashboard, re.MULTILINE).group(1).split()
    assert all(f"frontend/dashboard/{name}" in dockerfile for name in copied)
    assert re.search(r"^USER appuser$", dockerfile, re.MULTILINE)
    assert not re.search(r"^COPY .*(secrets|\.env|data/|backups)", dockerfile, re.MULTILINE)
    ignore = (RENDER / "Dockerfile.dockerignore").read_text(encoding="utf-8").split()
    assert {".env", "secrets/", "data/", "backups/"} <= set(ignore)


# --- Render blueprint ------------------------------------------------------------------------------------------

def test_render_blueprint_is_free_and_holds_no_secret():
    service = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))["services"][0]
    assert service["plan"] == "free" and service["runtime"] == "docker" and service["healthCheckPath"] == "/health"
    assert (ROOT / service["dockerfilePath"]).is_file()
    for item in service["envVars"]:
        if re.search(r"PASSWORD|SECRET|_KEY$", item["key"]):
            pytest.fail(f"{item['key']} must be a secret file, not a variable in render.yaml")
    values = {item["key"]: item.get("value") for item in service["envVars"]}
    assert values["POSTGRES_SSLMODE"] == "verify-full" and values["ANCHOR_DB_SSLMODE"] == "verify-full"
    assert values["DB_POOLING"] == "false" and values["ENABLE_DOCS"] == "false"
    assert set(load_run().REQUIRED) <= set(values)


# --- the laptop-only database tool -----------------------------------------------------------------------------

@pytest.fixture
def cloud_tool(tmp_path, monkeypatch):
    from tools import cloud_db
    secrets = tmp_path / "secrets"
    (secrets / "cloud").mkdir(parents=True)
    for name in ("cloud/postgres_password", "cloud/app_db_password", "cloud/anchor_db_password",
                 "data_encryption_key", "record_hmac_key", "audit_chain_key"):
        (secrets / name).write_text("test-only")
    monkeypatch.setattr(cloud_db, "ROOT", tmp_path)
    # the same commands, with their secret files in this test's folder instead of the real "secrets" folder
    monkeypatch.setattr(cloud_db, "COMMANDS", {
        name: (argv, {tmp_path / path.relative_to(ROOT): setting for path, setting in files.items()})
        for name, (argv, files) in cloud_db.COMMANDS.items()})
    settings_file = secrets / "cloud" / "settings.env"
    settings_file.write_text("POSTGRES_HOST=ep-x.eu-central-1.aws.neon.tech\nPOSTGRES_DB=randb\n"
                             "POSTGRES_USER=neondb_owner\nPOSTGRES_SSLMODE=verify-full\n")
    return cloud_db, settings_file


def test_cloud_tool_gives_each_command_only_its_own_secrets(cloud_tool):
    cloud_db, settings_file = cloud_tool
    found = cloud_db.read_settings(settings_file)
    migrate = " ".join(cloud_db.docker_command("migrate", found))
    checks = " ".join(cloud_db.docker_command("db-checks", found))
    assert "/run/secrets/postgres_password:ro" in migrate
    assert "postgres_password" not in checks and "data_encryption_key" not in checks
    assert "test-only" not in migrate                                # paths on the line, never values
    assert "--read-only" in migrate and "--cap-drop ALL" in migrate


@pytest.mark.parametrize("bad, problem", [
    ("POSTGRES_PASSWORD=hunter2hunter2\n", "does not belong"),
    ("POSTGRES_SSLMODE=require\n", "verify-full"),
    ("POSTGRES_HOST=db\n", "lab's own database"),
    ("POSTGRES_DB=randb; rm -rf /\n", "not allowed"),
])
def test_cloud_tool_refuses_unsafe_settings(cloud_tool, bad, problem):
    cloud_db, settings_file = cloud_tool
    settings_file.write_text(settings_file.read_text() + bad)
    with pytest.raises(ValueError, match=problem):
        cloud_db.read_settings(settings_file)


# --- the fit test ----------------------------------------------------------------------------------------------

def test_fit_test_passes_secrets_by_name_only_and_uses_the_free_host_limits():
    from tools import cloud_fit_test as fit
    env = {name: f"value-of-{name}" for name in fit.SECRET_NAMES}
    line = fit.lab_settings(env)
    assert not any("value-of-" in part for part in line)                  # names on the line, values in env
    assert fit.LIMITS == ["--memory", "512m", "--memory-swap", "512m", "--cpus", "0.1"]
    settings_given = dict(part.split("=", 1) for part in line if "=" in part)
    assert set(load_run().REQUIRED) - {"DB_POOLING"} <= set(settings_given) and settings_given["DB_POOLING"] == "false"


# --- the page's wording where there is no antivirus ------------------------------------------------------------

def test_the_page_never_promises_an_antivirus_the_host_does_not_have(monkeypatch):
    from dashboard import logic
    monkeypatch.setattr(logic, "ANTIVIRUS_HERE", False)
    assert "Antivirus" not in [name for name, _, _ in logic.file_checks()]
    assert "no antivirus" in logic.no_antivirus() and "again in a minute" not in logic.no_antivirus()
    monkeypatch.setattr(logic, "ANTIVIRUS_HERE", True)
    assert "Antivirus" in [name for name, _, _ in logic.file_checks()]

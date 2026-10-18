"""Regression tests for the first threat-model findings (docs/threat_model.md, section 7).

F-01  the API must never hold the database administrator password
F-02  invalid input must not be echoed back to the client
F-03  the API must not announce its server software
"""
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from app.config import Settings
from tests.test_auth import client, db, login  # noqa: F401  (reuse the auth test fixtures)

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- F-01

SECRET_VARIABLES = {"POSTGRES_PASSWORD", "APP_DB_PASSWORD", "JWT_SECRET", "RECORD_HMAC_KEY", "AUDIT_CHAIN_KEY",
                    "DATA_ENCRYPTION_KEY"}


def compose() -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def holders(secret: str) -> set:
    return {name for name, svc in compose()["services"].items() if secret in svc.get("secrets", [])}


def test_no_secret_is_passed_as_an_environment_variable():
    """F-06: secrets are files under /run/secrets, never variables visible to docker inspect."""
    for name, service in compose()["services"].items():
        assert "env_file" not in service, f"{name} must get an explicit variable list, not the whole .env"
        assert not SECRET_VARIABLES & set(service.get("environment", {})), name
    assert compose()["services"]["db"]["environment"]["POSTGRES_PASSWORD_FILE"] == "/run/secrets/postgres_password"
    assert all(spec["file"].startswith("./secrets/") for spec in compose()["secrets"].values())


def test_each_service_gets_only_its_own_secrets():
    """Key separation (F-01, SR-06): the API never holds the administrator password; the database and the
    migration job never hold the token, seal or audit keys. The data key is needed by the migration job only
    to encrypt rows stored before encryption existed (migration 0010); the database never gets it. The
    scheduled jobs get what their checks need, but never the token key or the administrator password."""
    assert holders("postgres_password") == {"db", "migrate"}
    assert holders("app_db_password") == {"migrate", "api", "jobs"}
    assert holders("jwt_secret") == {"api"}                         # only the API issues and checks tokens
    for key in ("record_hmac_key", "audit_chain_key"):
        assert holders(key) == {"api", "jobs"}, key                 # the scheduled checks need them too
    assert holders("data_encryption_key") == {"migrate", "api", "jobs"}


def test_anchor_volume_goes_only_to_the_api_and_the_jobs():
    mounts = {name for name, svc in compose()["services"].items()
              if any("anchors:" in str(v) for v in svc.get("volumes", []))}
    assert mounts == {"api", "jobs"}                          # the database container cannot reach the anchors


def test_secrets_folder_stays_out_of_git_and_the_image():
    for ignore_file in (".gitignore", "backend/.dockerignore"):
        assert "secrets/" in (ROOT / ignore_file).read_text(encoding="utf-8").splitlines()


def test_settings_read_docker_secret_files(tmp_path, monkeypatch):
    for variable in SECRET_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    (tmp_path / "jwt_secret").write_text("j" * 40 + "\n")            # a trailing newline is ignored
    (tmp_path / "app_db_password").write_text("app-password-from-file")
    loaded = Settings(_env_file=None, _secrets_dir=tmp_path, postgres_db="randb")
    assert loaded.jwt_signing_key() == "j" * 40
    assert loaded.app_db_password.get_secret_value() == "app-password-from-file"
    assert loaded.postgres_password is None                     # not given to this container


def test_every_key_must_be_different(monkeypatch):
    base = dict(_env_file=None, postgres_db="randb", app_db_password="x" * 20, jwt_secret="j" * 40)
    with pytest.raises(ValidationError, match="AUDIT_CHAIN_KEY must be different from RECORD_HMAC_KEY"):
        Settings(**base, record_hmac_key="r" * 40, audit_chain_key="r" * 40)
    with pytest.raises(ValidationError, match="AUDIT_CHAIN_KEY must be at least 32"):
        Settings(**base, audit_chain_key="short")
    monkeypatch.delenv("AUDIT_CHAIN_KEY", raising=False)
    with pytest.raises(RuntimeError, match="AUDIT_CHAIN_KEY is not set"):
        Settings(**base).audit_signing_key()


def test_record_seal_key_must_be_long_and_separate(monkeypatch):
    base = dict(_env_file=None, postgres_db="randb", app_db_password="x" * 20, jwt_secret="j" * 40)
    with pytest.raises(ValidationError, match="RECORD_HMAC_KEY must be at least 32"):
        Settings(**base, record_hmac_key="short")
    with pytest.raises(ValidationError, match="different from JWT_SECRET"):
        Settings(**base, record_hmac_key="j" * 40)
    monkeypatch.delenv("RECORD_HMAC_KEY", raising=False)
    with pytest.raises(RuntimeError, match="RECORD_HMAC_KEY is not set"):
        Settings(**base).record_signing_key()


def test_settings_without_admin_credentials_refuse_admin_access(monkeypatch):
    monkeypatch.delenv("POSTGRES_USER", raising=False)
    monkeypatch.delenv("POSTGRES_PASSWORD", raising=False)
    api_settings = Settings(_env_file=None, postgres_db="randb", app_db_password="x" * 20,
                            jwt_secret="k" * 40)
    with pytest.raises(RuntimeError, match="administrator credentials are not available"):
        api_settings.admin_credentials()


def test_missing_token_key_is_reported(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    migrate_settings = Settings(_env_file=None, postgres_db="randb", app_db_password="x" * 20)
    with pytest.raises(RuntimeError, match="JWT_SECRET is not set"):
        migrate_settings.jwt_signing_key()


def test_short_token_key_is_rejected():
    with pytest.raises(ValidationError, match="at least 32 characters"):
        Settings(_env_file=None, postgres_db="randb", app_db_password="x" * 20, jwt_secret="short")


# --------------------------------------------------------------------------- F-02

def test_invalid_input_is_not_echoed_back(client):
    secret_like = "My-Very-Long-Password-" * 6          # longer than the 128-character limit
    response = login(client, username="bad user!", password=secret_like)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request", "fields": ["password", "username"]}
    assert secret_like not in response.text             # the password is never returned
    assert "bad user!" not in response.text
    assert "pattern" not in response.text               # validation rules are not revealed


def test_malformed_json_gets_the_same_generic_answer(client):
    response = client.post("/auth/login", content="{not json", headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json()["detail"] == "Invalid request"


def test_rejected_input_is_logged_without_values(client, caplog):
    caplog.set_level("INFO", logger="ran_security")
    login(client, username="bad user!", password="whatever-password-123")
    messages = [r.getMessage() for r in caplog.records if r.name == "ran_security"]
    assert any("request_rejected reason=invalid_input route=/auth/login fields=username" in m for m in messages)
    assert not any("bad user!" in m or "whatever-password-123" in m for m in messages)


# --------------------------------------------------------------------------- F-03

def test_server_header_is_disabled_in_the_image():
    dockerfile = (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "--no-server-header" in dockerfile


# --------------------------------------------------------------------------- container hardening (T-29, SR-16)

def test_every_container_is_read_only_without_capabilities_and_limited():
    """Step 31: a break-in cannot change the image, gain rights or starve the laptop."""
    from tools.security_scan import ALLOWED_CAPABILITIES
    for name, service in compose()["services"].items():
        assert service["read_only"] is True, f"{name}: its files must be read-only"
        assert service["cap_drop"] == ["ALL"], name
        assert set(service.get("cap_add", [])) == ALLOWED_CAPABILITIES.get(name, set()), name
        assert "no-new-privileges:true" in service["security_opt"], name
        assert service["mem_limit"] and 0 < service["pids_limit"] <= 500, name
        assert service["logging"]["options"]["max-size"], f"{name}: logs must be rotated"
        assert "privileged" not in service and "network_mode" not in service, name
        for mount in service.get("tmpfs", []):
            assert "size=" in mount, f"{name}: in-memory folder {mount} needs a size limit"


def test_the_only_writable_places_are_the_ones_each_service_needs():
    services = compose()["services"]
    folders = {name: {m.split(":", 1)[0] for m in s.get("tmpfs", [])} for name, s in services.items()}
    assert folders["jobs"] >= {Settings.model_fields["jobs_heartbeat_file"].default.rsplit("/", 1)[0]}
    assert "uid=10001" in next(m for m in services["jobs"]["tmpfs"] if m.startswith("/run/ran"))
    assert folders["db"] == {"/var/run/postgresql", "/tmp"} and folders["proxy"] >= {"/var/cache/nginx", "/var/run"}
    assert services["api"]["volumes"] == ["./data:/data:ro", "anchors:/anchors"]
    assert "volumes" not in services["dashboard"]

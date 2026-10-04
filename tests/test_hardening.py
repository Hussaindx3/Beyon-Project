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

def compose_service(name: str) -> dict:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"][name]


def test_api_service_does_not_receive_admin_password():
    api = compose_service("api")
    assert "env_file" not in api, "api must get an explicit variable list, not the whole .env"
    assert "POSTGRES_PASSWORD" not in api["environment"]
    assert "POSTGRES_USER" not in api["environment"]


def test_only_migrate_service_holds_admin_password_besides_database():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    holders = {name for name, svc in services.items() if "POSTGRES_PASSWORD" in svc.get("environment", {})}
    assert holders == {"db", "migrate"}


def test_migrate_service_does_not_receive_token_key():
    assert "JWT_SECRET" not in compose_service("migrate")["environment"]


def test_record_seal_key_goes_only_to_the_api():
    """Key separation (SR-06): the database and the migration job never receive the seal key."""
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    holders = {name for name, svc in services.items() if "RECORD_HMAC_KEY" in svc.get("environment", {})}
    assert holders == {"api"}
    assert ":?" in services["api"]["environment"]["RECORD_HMAC_KEY"]       # compose refuses to start without it


def test_audit_chain_key_and_anchor_volume_go_only_to_the_api():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    holders = {name for name, svc in services.items() if "AUDIT_CHAIN_KEY" in svc.get("environment", {})}
    assert holders == {"api"} and ":?" in services["api"]["environment"]["AUDIT_CHAIN_KEY"]
    mounts = {name for name, svc in services.items() if any("anchors:" in str(v) for v in svc.get("volumes", []))}
    assert mounts == {"api"}                                  # the database container cannot reach the anchors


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
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "--no-server-header" in dockerfile

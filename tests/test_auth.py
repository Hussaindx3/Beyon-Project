"""Security tests for login, tokens and logout.

A temporary in-memory database is used, so these tests run anywhere.
"""
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, update
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.db import get_connection
from app.main import app
from app import audit
from app.schema import (anomaly, anomaly_run, audit_event, cells, chain_anchor, controllers, correction_request,
                        equipment, integrity_alert, integrity_check, integrity_seal, load_batch, publication,
                        publication_holdback, revoked_tokens, sectors, security_finding, site_sheet_decision, sites,
                        account_deletion, account_deletion_decision, password_reset_request, password_reset_outcome,
                        staging_tables, transmission, users, validation_issue, validation_run)
from app.security import JWT_AUDIENCE, JWT_ISSUER, create_access_token
from app.users import create_user

PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)

    @event.listens_for(engine, "connect")
    def attach_schema(dbapi_connection, _):
        dbapi_connection.execute("ATTACH DATABASE ':memory:' AS app")
        dbapi_connection.execute("ATTACH DATABASE ':memory:' AS staging")
        dbapi_connection.execute("ATTACH DATABASE ':memory:' AS core")
        dbapi_connection.execute("ATTACH DATABASE ':memory:' AS audit")

    users.metadata.create_all(engine, tables=[users, revoked_tokens, load_batch, *staging_tables.values(),
                                              validation_run, validation_issue, correction_request,
                                              controllers, sites, sectors, cells, equipment, transmission,
                                              publication, publication_holdback, site_sheet_decision,
                                              account_deletion, account_deletion_decision,
                                              password_reset_request, password_reset_outcome,
                                              integrity_seal, integrity_check, integrity_alert,
                                              audit_event, chain_anchor, anomaly_run, anomaly, security_finding])
    audit.target_engine = engine                           # security events go into the test audit chain

    def override():
        with engine.connect() as conn:
            yield conn

    app.dependency_overrides[get_connection] = override
    with engine.connect() as conn:
        create_user(conn, "eng1", "RAN Engineer", PASSWORD)
    yield engine
    app.dependency_overrides.clear()


@pytest.fixture
def client(db):
    return TestClient(app)


def login(client, username="eng1", password=PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def signed(claims, secret=None, algorithm="HS256"):
    secret = secret or settings.jwt_signing_key()
    return jwt.encode(claims, secret, algorithm=algorithm)


def base_claims(**overrides):
    now = datetime.now(timezone.utc)
    claims = {"sub": "1", "username": "eng1", "role": "RAN Engineer", "iat": now,
              "exp": now + timedelta(minutes=15), "jti": "test-jti", "iss": JWT_ISSUER, "aud": JWT_AUDIENCE}
    claims.update(overrides)
    return claims


# ---------------------------------------------------------------- passwords

def test_password_is_stored_as_argon2id_hash(db):
    with db.connect() as conn:
        stored = conn.execute(select(users.c.password_hash).where(users.c.username == "eng1")).scalar_one()
    assert stored.startswith("$argon2id$") and PASSWORD not in stored


@pytest.mark.parametrize("bad_password, reason", [
    ("short-pass", "at least 15"),
    ("my-name-is-eng1-ok", "username"),
    ("passwordpassword", "commonly used"),
    ("aaaaaaaaaaaaaaaaaaaa", "repetitive"),
])
def test_weak_passwords_are_rejected(db, bad_password, reason):
    with db.connect() as conn, pytest.raises(ValueError, match=reason):
        create_user(conn, "eng1x", "Intern", bad_password.replace("eng1", "eng1x"))


# ---------------------------------------------------------------- login (TC-01)

def test_valid_login_returns_short_lived_token(client):
    response = login(client)
    assert response.status_code == 200
    assert response.json()["expires_in"] == 60 * 60                   # one hour (DC-44)
    me = client.get("/auth/me", headers=bearer(response.json()["access_token"]))
    assert me.json()["user_id"] == 1 and me.json()["username"] == "eng1"
    assert me.json()["role"] == "RAN Engineer"


def test_wrong_password_and_unknown_user_get_the_same_generic_error(client):
    wrong = login(client, password="not-the-right-password")
    unknown = login(client, username="nobody", password="whatever-password-123")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid username or password"}


def test_account_locks_after_five_failed_attempts(client):
    for _ in range(5):
        assert login(client, password="wrong-password-attempt").status_code == 401
    # even the correct password is refused while the account is locked
    assert login(client).status_code == 401


# ---------------------------------------------------------------- tokens (TC-02, TC-03)

def test_request_without_token_is_rejected(client):
    assert client.get("/auth/me").status_code == 401


def test_token_with_changed_role_is_rejected(client):
    token = login(client).json()["access_token"]
    header, payload, signature = token.split(".")
    forged = jwt.encode(base_claims(role="Admin"), "attacker-guess-secret-000000000000", algorithm="HS256")
    tampered = ".".join([header, forged.split(".")[1], signature])  # new payload, old signature
    assert client.get("/auth/me", headers=bearer(tampered)).status_code == 401


def test_alg_none_token_is_rejected(client):
    unsigned = jwt.encode(base_claims(), key=None, algorithm="none")
    assert client.get("/auth/me", headers=bearer(unsigned)).status_code == 401


def test_token_signed_with_another_key_is_rejected(client):
    token = signed(base_claims(), secret="some-other-secret-key-that-is-long-enough")
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_expired_token_is_rejected(client):
    past = datetime.now(timezone.utc) - timedelta(minutes=30)
    token = signed(base_claims(iat=past, exp=past + timedelta(minutes=15)))
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_role_comes_from_database_not_from_token(client):
    token, _, _ = create_access_token(1, "eng1", "Admin")   # validly signed, but claims Admin
    assert client.get("/auth/me", headers=bearer(token)).json()["role"] == "RAN Engineer"


# ---------------------------------------------------------------- logout and disabled accounts

def test_logout_revokes_the_token(client):
    token = login(client).json()["access_token"]
    assert client.post("/auth/logout", headers=bearer(token)).status_code == 204
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_disabled_user_is_rejected_immediately(client, db):
    token = login(client).json()["access_token"]
    with db.connect() as conn:
        conn.execute(update(users).where(users.c.username == "eng1").values(is_active=False))
        conn.commit()
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401

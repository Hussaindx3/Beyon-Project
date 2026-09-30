"""Login hardening: rate limiting, password reset and change, documented error answers.

Covers SR-02 (sessions end on password change), SR-03 and TC-13 (rate limiting),
threat-model findings F-05, F-07 and F-09 (temporary passwords).
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.config import settings
from app.main import app
from app.schema import users
from app.users import create_user
from tests.test_auth import PASSWORD, bearer, client, db, login, signed  # noqa: F401
from tests.test_rbac import ids, people, token_for  # noqa: F401
from app.security import JWT_AUDIENCE, JWT_ISSUER


def older_token(user_id: int, username: str, role: str) -> str:
    """A valid token issued 10 seconds ago (a session that existed before a password change)."""
    issued = datetime.now(timezone.utc) - timedelta(seconds=10)
    return signed({"sub": str(user_id), "username": username, "role": role, "iat": issued,
                   "exp": issued + timedelta(minutes=15), "jti": f"old-session-{user_id}",
                   "iss": JWT_ISSUER, "aud": JWT_AUDIENCE})


# --------------------------------------------------------------------------- rate limiting (TC-13)

def test_login_is_rate_limited_per_client(client, monkeypatch, caplog):
    monkeypatch.setattr(settings, "login_rate_limit", "3/minute")
    caplog.set_level("INFO", logger="ran_security")
    for _ in range(3):
        assert login(client, password="wrong-password-attempt").status_code == 401
    blocked = login(client)                               # even the right password waits now
    assert blocked.status_code == 429
    assert blocked.json() == {"detail": "Too many requests"}
    assert int(blocked.headers["Retry-After"]) > 0
    assert any("rate_limited route=/auth/login" in r.getMessage() for r in caplog.records)


def test_spraying_many_usernames_is_also_limited(client, monkeypatch):
    """Lockout is per account; the rate limit is per client, so spraying is stopped too."""
    monkeypatch.setattr(settings, "login_rate_limit", "3/minute")
    codes = [login(client, username=f"user{n}", password="Summer2026-Summer2026").status_code for n in range(5)]
    assert codes == [401, 401, 401, 429, 429]


# --------------------------------------------------------------------------- admin password reset

def test_admin_reset_gives_new_password_and_ends_old_sessions(client, people):
    analyst_id = ids(client, "analyst1")
    old_session = older_token(analyst_id, "analyst1", "Data Analyst")
    assert client.get("/auth/me", headers=bearer(old_session)).status_code == 200

    admin = bearer(token_for(client, "admin1"))
    response = client.post(f"/admin/users/{analyst_id}/reset-password", headers=admin)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    temporary = response.json()["temporary_password"]
    assert len(temporary) >= 20

    assert client.get("/auth/me", headers=bearer(old_session)).status_code == 401    # session ended
    assert login(client, username="analyst1").status_code == 401                    # old password gone
    assert login(client, username="analyst1", password=temporary).status_code == 200


def test_reset_unlocks_account_and_never_logs_the_password(client, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    analyst_id = ids(client, "analyst1")
    for _ in range(5):
        login(client, username="analyst1", password="wrong-password-attempt")
    admin = bearer(token_for(client, "admin1"))
    temporary = client.post(f"/admin/users/{analyst_id}/reset-password", headers=admin).json()["temporary_password"]
    assert login(client, username="analyst1", password=temporary).status_code == 200   # unlocked
    messages = [r.getMessage() for r in caplog.records]
    assert any("admin_action action=reset_password actor=admin1 target=analyst1" in m for m in messages)
    assert not any(temporary in m for m in messages)


def test_admin_cannot_reset_own_password(client, people):
    admin_token = token_for(client, "admin1")
    admin_id = client.get("/auth/me", headers=bearer(admin_token)).json()["user_id"]
    assert client.post(f"/admin/users/{admin_id}/reset-password", headers=bearer(admin_token)).status_code == 403


# --------------------------------------------------------------------------- temporary passwords (F-09)

def reset(client, username: str) -> dict:
    """Admin resets the account (the user ID is looked up by the admin, not by signing in as the user)."""
    admin = bearer(token_for(client, "admin1"))
    user_id = next(u["user_id"] for u in client.get("/admin/users", headers=admin).json() if u["username"] == username)
    return client.post(f"/admin/users/{user_id}/reset-password", headers=admin).json()


def test_temporary_password_only_lets_the_user_change_it(client, people, caplog):
    """Found in manual testing: a temporary password could stay the user's password for ever."""
    caplog.set_level("INFO", logger="ran_security")
    issued = reset(client, "analyst1")
    hours = (datetime.fromisoformat(issued["expires_at"]) - datetime.now(timezone.utc)).total_seconds() / 3600
    assert settings.temp_password_hours - 0.1 < hours <= settings.temp_password_hours

    signed_in = login(client, username="analyst1", password=issued["temporary_password"]).json()
    assert signed_in["password_change_required"] is True
    temp = bearer(signed_in["access_token"])
    refused = client.get("/validation/runs", headers=temp)          # a route the role is normally allowed
    assert refused.status_code == 403 and refused.json() == {"detail": "Password change required"}
    assert any("access_denied reason=password_change_required username=analyst1 route=/validation/runs"
               in r.getMessage() for r in caplog.records)
    assert client.get("/auth/me", headers=temp).json()["must_change_password"] is True   # session routes stay open

    body = {"current_password": issued["temporary_password"], "new_password": NEW_PASSWORD}
    assert client.post("/auth/change-password", json=body, headers=temp).status_code == 204
    after = login(client, username="analyst1", password=NEW_PASSWORD).json()
    assert after["password_change_required"] is False
    assert client.get("/validation/runs", headers=bearer(after["access_token"])).status_code == 200


def test_temporary_password_cannot_be_kept_as_the_new_one(client, people):
    issued = reset(client, "analyst1")
    token = login(client, username="analyst1", password=issued["temporary_password"]).json()["access_token"]
    body = {"current_password": issued["temporary_password"], "new_password": issued["temporary_password"]}
    response = client.post("/auth/change-password", json=body, headers=bearer(token))
    assert response.status_code == 422 and "different from the current password" in response.text


def test_expired_temporary_password_no_longer_signs_in(client, people, db, caplog):
    caplog.set_level("INFO", logger="ran_security")
    issued = reset(client, "analyst1")
    with db.connect() as conn:                                        # 25 hours later, still not changed
        conn.execute(update(users).where(users.c.username == "analyst1")
                     .values(temp_password_expires_at=datetime.now(timezone.utc) - timedelta(hours=1)))
        conn.commit()
    response = login(client, username="analyst1", password=issued["temporary_password"])
    assert response.status_code == 401 and response.json() == {"detail": "Invalid username or password"}
    assert any("login_failed reason=temporary_password_expired username=analyst1" in r.getMessage()
               for r in caplog.records)
    assert reset(client, "analyst1")["temporary_password"]           # the way back: a fresh reset


def test_generated_accounts_start_with_a_temporary_password(db):
    with db.connect() as conn:
        create_user(conn, "newintern", "Intern", "a-generated-password-123", temporary=True)
        create_user(conn, "ownadmin", "Admin", "an-operator-chosen-pass-1")
        rows = dict(conn.execute(select(users.c.username, users.c.must_change_password)
                                 .where(users.c.username.in_(["newintern", "ownadmin"]))).all())
    assert rows == {"newintern": True, "ownadmin": False}


# --------------------------------------------------------------------------- change own password

NEW_PASSWORD = "a-brand-new-long-password"


def test_change_password_ends_every_session(client, people):
    engineer_id = ids(client, "eng1")
    session = older_token(engineer_id, "eng1", "RAN Engineer")
    body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    assert client.post("/auth/change-password", json=body, headers=bearer(session)).status_code == 204
    assert client.get("/auth/me", headers=bearer(session)).status_code == 401      # signed out
    assert login(client).status_code == 401                                          # old password
    assert login(client, password=NEW_PASSWORD).status_code == 200                  # new password


def test_wrong_current_password_is_refused_and_logged(client, caplog):
    caplog.set_level("INFO", logger="ran_security")
    token = login(client).json()["access_token"]
    body = {"current_password": "not-my-password-at-all", "new_password": NEW_PASSWORD}
    response = client.post("/auth/change-password", json=body, headers=bearer(token))
    assert response.status_code == 400
    assert login(client).status_code == 200                                          # unchanged
    assert any("password_change_failed reason=wrong_current_password username=eng1" in r.getMessage()
               for r in caplog.records)


@pytest.mark.parametrize("new_password, reason", [
    ("Short-Pass1", "at least 15"),
    (PASSWORD, "different from the current password"),
])
def test_new_password_must_meet_the_policy(client, new_password, reason):
    token = login(client).json()["access_token"]
    body = {"current_password": PASSWORD, "new_password": new_password}
    response = client.post("/auth/change-password", json=body, headers=bearer(token))
    assert response.status_code == 422 and reason in response.text
    assert "Short-Pass1" not in response.text


# --------------------------------------------------------------------------- documented answers

def test_error_answers_are_documented():
    spec = app.openapi()["paths"]
    assert {"401", "403", "422"} <= set(spec["/admin/users"]["get"]["responses"])
    assert {"401", "422", "429"} <= set(spec["/auth/login"]["post"]["responses"])
    assert "401" in spec["/auth/me"]["get"]["responses"]
    assert spec["/auth/login"]["post"]["responses"]["422"]["content"]["application/json"]["schema"]["$ref"] \
        .endswith("/InvalidRequest")

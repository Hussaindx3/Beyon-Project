"""RAN Guard reports: enrolment, device tokens, reports in the audit chain, and what is refused."""
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import select

from app.config import settings
from app.guard_reports import DEVICE_AUDIENCE
from app.schema import audit_event
from app.security import JWT_ALGORITHM, JWT_ISSUER
from app.users import create_user
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401  (shared fixtures)

SHA = "468ffe129c395abf6b21a09efdf261910a95fb98aa982ead73caa7b2b684577e"
REPORT = {"sha256": SHA, "kind": "exe", "extension": ".xlsx", "verdict": "BLOCKED",
          "reasons": ["disguised_program"]}


@pytest.fixture
def admin(db):
    with db.connect() as conn:
        create_user(conn, "admin1", "Admin", PASSWORD)
    return "admin1"


def user_token(client, username):
    response = login(client, username=username)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def enrol(client, admin, device="BTC-LT-0412"):
    response = client.post("/guard/devices", json={"device": device}, headers=bearer(user_token(client, admin)))
    assert response.status_code == 201, response.text
    return response.json()


def events(db, event_type):
    with db.connect() as conn:
        return [dict(r) for r in conn.execute(select(audit_event).where(audit_event.c.event_type == event_type)
                                              .order_by(audit_event.c.event_id)).mappings()]


def test_admin_enrols_a_computer_and_its_report_reaches_the_audit_chain(client, db, admin):
    device = enrol(client, admin)
    assert device["device"] == "BTC-LT-0412" and device["token"] and device["token_id"]
    assert events(db, "guard_device_enrolled")[0]["username"] == "admin1"

    response = client.post("/guard/reports", json=REPORT, headers=bearer(device["token"]))
    assert response.status_code == 202 and response.json() == {"recorded": True}
    [event] = events(db, "guard_file_blocked")
    assert event["severity"] == "WARNING" and event["username"] == "guard:BTC-LT-0412"
    assert SHA in event["message"] and "reasons=disguised_program" in event["message"]


def test_a_warning_is_stored_as_information(client, db, admin):
    token = enrol(client, admin)["token"]
    body = {**REPORT, "kind": "exe", "extension": ".exe", "verdict": "WARNING", "reasons": ["program"]}
    assert client.post("/guard/reports", json=body, headers=bearer(token)).status_code == 202
    [event] = events(db, "guard_file_warning")
    assert event["severity"] == "INFO"


@pytest.mark.parametrize("role", ["RAN Engineer", "Data Analyst", "Auditor", "Intern"])
def test_only_an_admin_enrols_computers(client, db, role):
    with db.connect() as conn:
        create_user(conn, "someone", role, PASSWORD)
    response = client.post("/guard/devices", json={"device": "PC-1"}, headers=bearer(user_token(client, "someone")))
    assert response.status_code == 403


def test_a_user_token_cannot_send_reports(client, db):
    assert client.post("/guard/reports", json=REPORT, headers=bearer(user_token(client, "eng1"))).status_code == 401
    assert not events(db, "guard_file_blocked")


def test_a_device_token_opens_nothing_but_reports(client, db, admin):
    token = enrol(client, admin)["token"]
    for method, path in (("GET", "/auth/me"), ("GET", "/audit/events"), ("GET", "/sites"), ("POST", "/guard/devices")):
        assert client.request(method, path, json={"device": "X"}, headers=bearer(token)).status_code == 401, path


def test_no_token_and_forged_tokens_are_refused(client, db, admin):
    now = datetime.now(timezone.utc)
    claims = {"sub": "guard:PC-1", "device": "PC-1", "scope": "guard:report", "iat": now,
              "exp": now + timedelta(days=1), "jti": "11111111-2222-3333-4444-555555555555",
              "iss": JWT_ISSUER, "aud": DEVICE_AUDIENCE}
    forged = {
        "wrong key": jwt.encode(claims, "x" * 40, algorithm=JWT_ALGORITHM),
        "expired": jwt.encode({**claims, "exp": now - timedelta(minutes=1)}, settings.jwt_signing_key(),
                              algorithm=JWT_ALGORITHM),
        "wrong scope": jwt.encode({**claims, "scope": "admin"}, settings.jwt_signing_key(), algorithm=JWT_ALGORITHM),
        "bad device name": jwt.encode({**claims, "device": "a b;rm"}, settings.jwt_signing_key(),
                                      algorithm=JWT_ALGORITHM),
    }
    assert client.post("/guard/reports", json=REPORT).status_code == 401
    for name, token in forged.items():
        assert client.post("/guard/reports", json=REPORT, headers=bearer(token)).status_code == 401, name
    assert not events(db, "guard_file_blocked")
    assert len(events(db, "guard_report_rejected")) == len(forged) + 1


def test_a_revoked_computer_can_no_longer_report(client, db, admin):
    device = enrol(client, admin)
    response = client.post("/guard/devices/revoke", json={"token_id": device["token_id"]},
                           headers=bearer(user_token(client, admin)))
    assert response.status_code == 204
    assert client.post("/guard/reports", json=REPORT, headers=bearer(device["token"])).status_code == 401
    assert events(db, "guard_device_revoked")


@pytest.mark.parametrize("change", [
    {"sha256": "not-a-hash"}, {"kind": "virus"}, {"verdict": "CLEAN"}, {"reasons": []},
    {"reasons": ["something new"]}, {"extension": "xlsx"}, {"file_name": "salaries.xlsx"},
])
def test_reports_take_only_closed_lists_and_strict_patterns(client, db, admin, change):
    token = enrol(client, admin)["token"]
    response = client.post("/guard/reports", json={**REPORT, **change}, headers=bearer(token))
    assert response.status_code == 422
    assert "salaries" not in response.text                    # input is never echoed


def test_device_names_are_strict(client, db, admin):
    for name in ("", "a b", "x" * 41, "../etc", "PC-1;DROP"):
        response = client.post("/guard/devices", json={"device": name}, headers=bearer(user_token(client, admin)))
        assert response.status_code == 422, name

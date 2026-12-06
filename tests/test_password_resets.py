""""Forgot your password?" (DC-68, TC-74): a person asks on the sign-in page, an Admin answers in person.

The answer is always the same (nobody learns which names exist), a request changes nothing on the account, one
request waits per account, a disabled account gets none, and the requests per address are limited. An Admin sees
the requests and gives a temporary password with the usual reset (API or the lab server's command), which closes
the request; or dismisses it. Never the Admin's own request (SoD-4). Every step is in the audit chain.
"""
from pathlib import Path

from sqlalchemy import select, update

from app.config import settings
from app.password_resets import ANSWER
from app.schema import password_reset_outcome, password_reset_request, users
from app.users import create_user, reset_password
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401
from tests.test_rbac import ids, people, token_for  # noqa: F401

MIGRATION = Path(__file__).resolve().parents[1] / "backend" / "migrations" / "versions" / \
    "0018_password_reset_requests.py"


def forgot(client, username):
    return client.post("/auth/forgot-password", json={"username": username})


def requests_of(client, admin="admin1"):
    response = client.get("/admin/password-resets", headers=bearer(token_for(client, admin)))
    assert response.status_code == 200, response.text
    return response.json()


def stored(db):
    with db.connect() as conn:
        return conn.execute(select(password_reset_request)).mappings().all()


def test_a_request_tells_the_admins_and_changes_nothing_on_the_account(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    answer = forgot(client, "intern1")
    assert answer.status_code == 202 and answer.json() == {"detail": ANSWER}
    assert login(client, username="intern1").status_code == 200       # the old password still works: no lock-out
    with db.connect() as conn:
        account = conn.execute(select(users).where(users.c.username == "intern1")).mappings().one()
    assert not account["must_change_password"] and account["locked_until"] is None
    waiting = requests_of(client)
    assert [(r["username"], r["status"], r["closed_by"]) for r in waiting] == [("intern1", "Waiting", None)]
    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("password_reset_requested username=intern1 request_id=") for m in messages)


def test_the_same_answer_whatever_the_name_and_no_second_request(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    with db.begin() as conn:
        conn.execute(update(users).where(users.c.username == "auditor1").values(is_active=False))
    answers = [forgot(client, name) for name in ("nobody9", "auditor1", "analyst1", "analyst1")]
    assert {(a.status_code, a.json()["detail"]) for a in answers} == {(202, ANSWER)}      # one answer for all
    assert [r["username"] for r in stored(db)] == ["analyst1"]          # unknown and disabled: none; one waits
    messages = " ".join(r.getMessage() for r in caplog.records)
    for reason in ("unknown_user username=nobody9", "disabled_account username=auditor1",
                   "already_waiting username=analyst1"):
        assert f"password_reset_request_ignored reason={reason}" in messages


def test_a_name_that_breaks_the_rule_or_an_extra_field_is_refused(client, db):
    assert forgot(client, "bad name!").status_code == 422
    assert forgot(client, "ab").status_code == 422
    assert client.post("/auth/forgot-password", json={"username": "eng1", "role": "Admin"}).status_code == 422
    assert stored(db) == []


def test_a_reset_by_an_admin_or_on_the_server_closes_the_request(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    forgot(client, "intern1")
    forgot(client, "analyst1")
    admin = bearer(token_for(client, "admin1"))
    given = client.post(f"/admin/users/{ids(client, 'intern1')}/reset-password", headers=admin)
    assert given.status_code == 200
    with db.connect() as conn:
        assert reset_password(conn, "analyst1", "another-long-enough-password") != []    # the lab server's command
    closed = {r["username"]: (r["status"], r["closed_by"]) for r in requests_of(client)}
    assert closed == {"intern1": ("Password given", "admin1"), "analyst1": ("Password given", "cli")}
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "action=reset_password actor=admin1 target=intern1 reset_requests_closed=1" in messages
    assert forgot(client, "intern1").status_code == 202                  # closed: a new request may be made
    assert [r["status"] for r in requests_of(client) if r["username"] == "intern1"] == ["Waiting", "Password given"]


def test_an_admin_dismisses_a_request_once_and_never_their_own(client, db, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    with db.connect() as conn:
        create_user(conn, "admin2", "Admin", PASSWORD)
    forgot(client, "intern1")
    forgot(client, "admin1")
    by_name = {r["username"]: r["request_id"] for r in requests_of(client)}
    admin1 = bearer(token_for(client, "admin1"))
    own = client.post(f"/admin/password-resets/{by_name['admin1']}/dismiss", headers=admin1)
    assert own.status_code == 403                                        # SoD-4: another Admin decides
    done = client.post(f"/admin/password-resets/{by_name['intern1']}/dismiss", headers=admin1)
    assert done.status_code == 200 and (done.json()["status"], done.json()["closed_by"]) == ("Dismissed", "admin1")
    again = client.post(f"/admin/password-resets/{by_name['intern1']}/dismiss", headers=admin1)
    assert again.status_code == 409
    assert client.post("/admin/password-resets/9999/dismiss", headers=admin1).status_code == 404
    other = client.post(f"/admin/password-resets/{by_name['admin1']}/dismiss",
                        headers=bearer(token_for(client, "admin2")))
    assert other.status_code == 200
    assert login(client, username="intern1").status_code == 200          # dismissing changes nothing either
    messages = " ".join(r.getMessage() for r in caplog.records)
    assert "action=dismiss_password_reset actor=admin1 target=intern1" in messages
    assert "sod_violation rule=SoD-4 action=dismiss_password_reset username=admin1" in messages


def test_only_an_admin_reads_or_dismisses_the_requests(client, db, people):
    forgot(client, "intern1")
    with db.connect() as conn:
        request_id = conn.execute(select(password_reset_request.c.request_id)).scalar_one()
    for name in ("eng1", "analyst1", "auditor1", "intern1"):
        headers = bearer(token_for(client, name))
        assert client.get("/admin/password-resets", headers=headers).status_code == 403
        assert client.post(f"/admin/password-resets/{request_id}/dismiss", headers=headers).status_code == 403
    assert client.get("/admin/password-resets").status_code == 401
    with db.connect() as conn:
        assert conn.execute(select(password_reset_outcome)).first() is None


def test_requests_per_address_are_limited(client, db, people, monkeypatch):
    monkeypatch.setattr(settings, "forgot_password_rate_limit", "2/minute")
    assert [forgot(client, "intern1").status_code for _ in range(3)] == [202, 202, 429]


def test_the_tables_are_insert_only_for_the_api():
    text = MIGRATION.read_text(encoding="utf-8")
    assert text.count("GRANT SELECT, INSERT ON") == 1 and "UPDATE" not in text and "DELETE" not in text
    assert "'password_reset_request', 'password_reset_outcome'" in text

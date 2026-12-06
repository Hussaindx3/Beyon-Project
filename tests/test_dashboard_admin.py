"""Accounts and devices (DC-40): the Admin's page (accounts by role and state; disable, enable, unlock, change
role; RAN Guard computers from the audit chain, revoke) and the command line that makes accounts and passwords, so
no password is ever on a screen (python -m app.users create --temporary / reset)."""
from datetime import date

import pytest
from sqlalchemy import select

from app import db as app_db
from app import users as cli
from app.schema import ROLES, audit_event, users
from dashboard import logic
from dashboard.client import NotAllowed
from tests.test_auth import PASSWORD, client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import permissions_of, signed_in
from tests.test_rbac import people  # noqa: F401

NEW_PASSWORD = "a-new-temporary-pass-2026"


def account(db, username):
    with db.connect() as conn:
        return conn.execute(select(users).where(users.c.username == username)).mappings().first()


# --------------------------------------------------------------------------- the command line

def test_reset_gives_a_temporary_password_unlocks_the_account_and_ends_its_sessions(db):
    with db.connect() as conn:
        conn.execute(users.update().where(users.c.username == "eng1").values(failed_attempts=5))
        conn.commit()
        cli.reset_password(conn, "eng1", NEW_PASSWORD)
        with pytest.raises(ValueError, match="does not exist"):
            cli.reset_password(conn, "nobody1", NEW_PASSWORD)
        with pytest.raises(ValueError, match="at least"):
            cli.reset_password(conn, "eng1", "short")
    row = account(db, "eng1")
    assert row["must_change_password"] and row["temp_password_expires_at"] and row["failed_attempts"] == 0
    assert row["locked_until"] is None and row["tokens_valid_after"] is not None


def test_the_command_line_types_the_password_in_hidden_and_writes_the_action_to_the_audit_chain(
        db, monkeypatch, capsys):
    monkeypatch.setattr(app_db, "engine", db)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: NEW_PASSWORD)          # pasted, never echoed
    monkeypatch.setattr("sys.argv", ["app.users", "create", "--username", "guest1", "--role", "Intern",
                                     "--temporary"])
    cli.main()
    assert account(db, "guest1")["must_change_password"]
    monkeypatch.setattr("sys.argv", ["app.users", "reset", "--username", "guest1"])
    cli.main()
    out = capsys.readouterr().out
    assert NEW_PASSWORD not in out and "temporary" in out                             # never on the screen
    with db.connect() as conn:
        actions = [r.message for r in conn.execute(select(audit_event.c.message)
                                                   .where(audit_event.c.event_type == "admin_action"))]
    assert actions == [f"admin_action action=create_user actor=cli target=guest1 role=Intern "
                       f"user_id={account(db, 'guest1')['user_id']}",                # its own ID (DC-66)
                       "admin_action action=reset_password actor=cli target=guest1"]


# --------------------------------------------------------------------------- shaped for the page

ENROLLED = [{"event_id": 4, "occurred_at": "2026-10-20T07:00:00Z", "username": "admin1",
             "message": "guard_device_enrolled device=BTC-LT-0412 token_id=t-1 expires=2027-04-18 actor=admin1"},
            {"event_id": 9, "occurred_at": "2026-10-25T07:00:00Z", "username": "admin1",
             "message": "guard_device_enrolled device=BTC-LT-0999 token_id=t-2 expires=2027-04-23 actor=admin1"},
            {"event_id": 2, "occurred_at": "2026-04-01T07:00:00Z", "username": "admin1",
             "message": "guard_device_enrolled device=OLD-PC token_id=t-0 expires=2026-09-28 actor=admin1"}]
REVOKED = [{"event_id": 10, "message": "guard_device_revoked token_id=t-1 actor=admin1"}]


def test_computers_come_from_the_audit_chain_revoked_or_expired_in_words():
    rows = logic.device_rows(ENROLLED, REVOKED, today=date(2026, 10, 26))
    assert [(r["computer"], r["status"]) for r in rows] == [("BTC-LT-0999", "Active"), ("BTC-LT-0412", "Revoked"),
                                                            ("OLD-PC", "Expired")]
    assert rows[0]["enrolled_by"] == "admin1" and rows[0]["token_id"] == "t-2" and "token" not in rows[0]


def test_accounts_are_shown_in_words_and_counted():
    accounts = [{"user_id": 1, "username": "admin1", "role": "Admin", "is_active": True, "locked": False,
                 "must_change_password": False},
                {"user_id": 2, "username": "eng4", "role": "RAN Engineer", "is_active": False, "locked": True,
                 "must_change_password": True}]
    rows = logic.account_rows(accounts, "admin1")
    assert rows[0]["note"] == "You" and (rows[1]["status"], rows[1]["locked"], rows[1]["password"]) == \
        ("Disabled", "Locked", "Temporary")
    assert dict((k, v) for k, v in logic.account_figures(accounts)) == {
        "Accounts": "2", "Active": "1", "Disabled": "1", "Locked": "1", "Temporary password": "1", "Deleted": "0"}
    assert logic.ROLES == tuple(ROLES)                                              # the API's own roles


# --------------------------------------------------------------------------- through the API, as the Admin

def test_the_admin_sees_accounts_and_computers_and_the_api_keeps_sod_4(client, db, people):
    admin = signed_in(db, "admin1")
    enrolled = admin.post("/guard/devices", {"device": "BTC-LT-0412"})
    view = logic.admin_view(admin)
    assert {a["username"] for a in view["accounts"]} >= {"admin1", "eng1", "intern1"}
    [device] = view["devices"]
    assert (device["computer"], device["status"], device["token_id"]) == ("BTC-LT-0412", "Active",
                                                                         enrolled["token_id"])
    admin.post("/guard/devices/revoke", {"token_id": enrolled["token_id"]})
    assert logic.admin_view(admin)["devices"][0]["status"] == "Revoked"

    intern = next(a for a in view["accounts"] if a["username"] == "intern1")
    assert admin.patch(f"/admin/users/{intern['user_id']}/role", {"role": "Data Analyst"})["role"] == "Data Analyst"
    assert admin.post(f"/admin/users/{intern['user_id']}/disable")["is_active"] is False   # kept, not deleted
    me = next(a for a in view["accounts"] if a["username"] == "admin1")
    with pytest.raises(NotAllowed):
        admin.post(f"/admin/users/{me['user_id']}/disable")                            # never one's own (SoD-4)
    with pytest.raises(NotAllowed):
        logic.admin_view(signed_in(db, "auditor1"))                                    # only the Admin


# --------------------------------------------------------------------------- the page

ACCOUNTS = [{"user_id": 1, "username": "admin1", "role": "Admin", "is_active": True, "locked": False,
             "must_change_password": False},
            {"user_id": 7, "username": "eng4", "role": "RAN Engineer", "is_active": True, "locked": True,
             "must_change_password": False}]


RESETS = [{"request_id": 4, "user_id": 7, "username": "eng4", "requested_at": "2026-12-06T07:10:00Z",
           "status": "Password given", "closed_by": "admin1", "closed_at": "2026-12-06T07:30:00Z"},
          {"request_id": 5, "user_id": 7, "username": "eng4", "requested_at": "2026-12-06T08:00:00Z",
           "status": "Waiting", "closed_by": None, "closed_at": None}]


class AdminApi:
    def __init__(self):
        self.me = {"username": "admin1", "role": "Admin", "permissions": permissions_of("Admin")}
        self.calls = []

    def can(self, permission):
        return permission in self.me["permissions"]

    def get(self, path, **params):
        if path == "/admin/users":
            return ACCOUNTS
        if path == "/audit/events":
            found = [e for e in ENROLLED if params["event_type"] == "guard_device_enrolled"]
            return {"total": len(found), "items": found}
        if path == "/admin/password-resets":                        # DC-68
            return RESETS
        raise AssertionError(path)

    def post(self, path, body=None, timeout=None):
        self.calls.append((path, body))
        return {}

    def patch(self, path, body):
        self.calls.append((path, body))
        return {}


def admin_page():
    from dashboard import views
    views.admin_page()


def actions_for():
    import streamlit as st
    from dashboard import views
    views.account_actions(st.session_state["account"], "admin1")


def test_the_page_shows_counts_the_commands_and_both_tables_and_no_password():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(admin_page, default_timeout=30)
    page.session_state["api"] = AdminApi()
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Accounts and devices"]
    assert {m.label: m.value for m in page.metric}["Locked"] == "1"
    assert "app.users create" in page.code[0].value and "app.users reset" in page.code[0].value
    assert page.dataframe[0].value["note"].tolist() == ["You", ""]
    assert page.dataframe[1].value["status"].tolist() == ["Waiting", "Password given"]    # DC-68: waiting first
    assert page.dataframe[2].value["computer"].tolist() == ["BTC-LT-0999", "BTC-LT-0412", "OLD-PC"]
    assert not any("password" in str(v).lower() and len(str(v)) > 20 for v in page.dataframe[0].value.values.ravel())


def test_an_admin_is_offered_nothing_on_their_own_account():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(actions_for, default_timeout=30)
    page.session_state["api"], page.session_state["account"] = AdminApi(), ACCOUNTS[0]
    page.run()
    assert "your own account" in page.info[0].value and not page.button


def test_disabling_needs_the_box_ticked_and_unlock_goes_to_the_api():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(actions_for, default_timeout=30)
    fake = AdminApi()
    page.session_state["api"], page.session_state["account"] = fake, ACCOUNTS[1]
    page.run()
    assert [b.label for b in page.button] == ["Unlock", "Change role", "Disable", "Ask to delete"]   # DC-63
    page.button[2].click().run()
    assert "Tick the box first" in page.warning[0].value and fake.calls == []
    page.button[0].click().run()
    assert fake.calls == [("/admin/users/7/unlock", None)]

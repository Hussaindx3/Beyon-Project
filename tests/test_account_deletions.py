"""Deleting an account (DC-63): an Admin asks, two RAN Engineers approve. TC-71. An engineer reads only the
requests that wait for them (DC-64).

The account is disabled at once; the second approval by another engineer deletes it for good. Never the Admin
who asked, never the account itself, never twice by one engineer, never an engineer whose account is less than
7 days old. The account's row and the audit chain stay; its name may later be given to a new account, with
its own ID (DC-66).
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from app import audit
from app.schema import account_deletion_decision, audit_event, users
from app.users import create_user, reset_password
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401
from tests.test_rbac import people, token_for  # noqa: F401


def older(db, *names, days=30):
    """Accounts made long ago (an engineer decides a deletion only from an account older than 7 days)."""
    with db.begin() as conn:
        conn.execute(update(users).where(users.c.username.in_(names))
                     .values(created_at=datetime.now(timezone.utc) - timedelta(days=days)))


@pytest.fixture
def lab(client, db, people):
    """admin1 and admin2, engineers eng1, eng2 and eng3 (eng3 new), and the account to delete: intern1."""
    with db.connect() as conn:
        for name, role in (("admin2", "Admin"), ("eng2", "RAN Engineer"), ("eng3", "RAN Engineer")):
            create_user(conn, name, role, PASSWORD)
    older(db, "eng1", "eng2")
    tokens = {name: bearer(token_for(client, name)) for name in ("admin1", "admin2", "eng1", "eng2", "eng3",
                                                                  "analyst1", "auditor1", "intern1")}
    users_list = client.get("/admin/users", headers=tokens["admin1"]).json()
    return {"tokens": tokens, "id": {u["username"]: u["user_id"] for u in users_list}}


def ask(client, lab, name="intern1", by="admin1"):
    return client.post(f"/admin/users/{lab['id'][name]}/delete-request", headers=lab["tokens"][by])


def row(db, name):
    with db.connect() as conn:
        return conn.execute(select(users).where(users.c.username == name)).mappings().one()


def test_two_engineers_delete_an_account_and_its_name_is_kept_for_the_history(client, db, lab, caplog):
    caplog.set_level("INFO", logger="ran_security")
    tokens = lab["tokens"]
    assert client.get("/auth/me", headers=tokens["intern1"]).status_code == 200
    asked = ask(client, lab)
    assert asked.status_code == 201, asked.text
    request = asked.json()
    assert (request["status"], request["approvals"], request["username"], request["requested_by"]) == \
        ("Waits for approval", 0, "intern1", "admin1")
    assert client.get("/auth/me", headers=tokens["intern1"]).status_code == 401       # disabled at once
    assert login(client, username="intern1").status_code == 401
    listed = {u["username"]: u for u in client.get("/admin/users", headers=tokens["admin1"]).json()}
    assert listed["intern1"]["deletion_waiting"] and not listed["intern1"]["is_active"]
    assert not listed["intern1"]["deleted"]

    first = client.post(f"/account-deletions/{request['request_id']}/approve", headers=tokens["eng1"])
    assert first.status_code == 200 and (first.json()["status"], first.json()["approvals"]) == \
        ("Waits for approval", 1)
    again = client.post(f"/account-deletions/{request['request_id']}/approve", headers=tokens["eng1"])
    assert again.status_code == 409                                         # one person approves once
    assert row(db, "intern1")["deleted_at"] is None                         # one approval deletes nothing

    second = client.post(f"/account-deletions/{request['request_id']}/approve", headers=tokens["eng2"])
    assert second.status_code == 200
    done = second.json()
    assert (done["status"], done["approvals"], done["approved_by"]) == ("Deleted", 2, ["eng1", "eng2"])
    assert done["decided_at"] is not None
    deleted = row(db, "intern1")
    assert deleted["deleted_at"] is not None and not deleted["is_active"]
    assert login(client, username="intern1").status_code == 401             # never signs in again
    third = client.post(f"/account-deletions/{request['request_id']}/refuse", headers=tokens["eng1"])
    assert third.status_code == 409                                         # decided: nothing changes it

    # never used again: not enabled, unlocked, given a password or a role, nor its name given to anyone else
    target = lab["id"]["intern1"]
    for verb in ("enable", "unlock", "disable", "reset-password"):
        assert client.post(f"/admin/users/{target}/{verb}", headers=tokens["admin1"]).status_code == 409
    assert client.patch(f"/admin/users/{target}/role", json={"role": "Auditor"},
                        headers=tokens["admin1"]).status_code == 409
    assert ask(client, lab).status_code == 409
    with db.connect() as conn:
        with pytest.raises(ValueError, match="deleted"):
            reset_password(conn, "intern1", "another-long-enough-password")    # the deleted one: never again
    listed = {u["username"]: u for u in client.get("/admin/users", headers=tokens["admin1"]).json()}
    assert listed["intern1"]["deleted"] and not listed["intern1"]["deletion_waiting"]

    # DC-66: the name may be given to a new account, with its own ID; the deleted one stays as it was
    again = client.post("/admin/users", json={"username": "intern1", "role": "Intern",
                                              "password": "a-long-enough-new-password"}, headers=tokens["admin1"])
    assert again.status_code == 201 and again.json()["user_id"] != target and not again.json()["deleted"]
    twice = client.post("/admin/users", json={"username": "intern1", "role": "Intern",
                                              "password": "a-long-enough-new-password"}, headers=tokens["admin1"])
    assert twice.status_code == 409                                        # one live account per name
    with db.connect() as conn:
        with pytest.raises(ValueError, match="already exists"):
            create_user(conn, "intern1", "Intern", "another-long-enough-password")
        reset_password(conn, "intern1", "another-long-enough-password")    # the new account, never the old one
        both = conn.execute(select(users).where(users.c.username == "intern1")
                            .order_by(users.c.user_id)).mappings().all()
    assert [(u["user_id"], u["deleted_at"] is not None) for u in both] == [(target, True), (again.json()["user_id"],
                                                                                           False)]
    assert both[0]["password_hash"] == deleted["password_hash"] and not both[0]["is_active"]   # untouched
    assert login(client, username="intern1", password="another-long-enough-password").status_code == 200
    rows = {u["user_id"]: u for u in client.get("/admin/users", headers=tokens["admin1"]).json()}
    assert rows[target]["deleted"] and not rows[again.json()["user_id"]]["deleted"]
    assert client.post(f"/admin/users/{target}/enable", headers=tokens["admin1"]).status_code == 409

    # the history keeps its meaning: intern1's own events stay, and the chain still verifies
    with db.connect() as conn:
        names = conn.execute(select(audit_event.c.username)).scalars().all()
        assert "intern1" in names and audit.verify_chain(conn)["valid"]
        types = conn.execute(select(audit_event.c.event_type)).scalars().all()
    assert {"admin_action", "account_deletion", "account_deleted"} <= set(types)
    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("account_deleted actor=eng2 target=intern1") and "approved_by=eng1,eng2" in m
               for m in messages)
    assert any(m.startswith("admin_action action=create_user actor=admin1 target=intern1") and
               m.endswith(f"reuses_name_of={target}") for m in messages)            # the reuse is on record (DC-66)
    assert all(r.levelname == "WARNING" for r in caplog.records
               if r.getMessage().startswith(("account_deleted", "account_deletion", "admin_action")))


def test_who_may_ask_and_who_may_decide(client, db, lab):
    tokens = lab["tokens"]
    own = client.post(f"/admin/users/{lab['id']['admin1']}/delete-request", headers=tokens["admin1"])
    assert own.status_code == 403                                           # never one's own account (SoD-4)
    for name in ("eng1", "analyst1", "auditor1", "intern1"):
        assert ask(client, lab, "eng3", by=name).status_code == 403         # only an Admin asks
    request = ask(client, lab, "analyst1").json()
    assert ask(client, lab, "analyst1", by="admin2").status_code == 409     # one request at a time
    path = f"/account-deletions/{request['request_id']}"
    for name in ("admin1", "admin2", "auditor1"):
        assert client.post(f"{path}/approve", headers=tokens[name]).status_code == 403   # engineers only
    new = client.post(f"{path}/approve", headers=tokens["eng3"])
    assert new.status_code == 403 and "less than 7 days" in new.json()["detail"]  # an Admin makes accounts
    assert client.post(f"{path}/refuse", headers=tokens["eng3"]).status_code == 403
    for name in ("auditor1", "eng1", "admin2"):
        assert client.get("/account-deletions", headers=tokens[name]).status_code == 200
    assert client.get("/account-deletions", headers=tokens["intern1"]).status_code == 403
    assert client.post("/account-deletions/999999/approve", headers=tokens["eng1"]).status_code == 404
    assert client.post("/admin/users/999999/delete-request", headers=tokens["admin1"]).status_code == 404


def test_the_admin_who_asked_and_the_account_itself_never_decide_even_in_the_database(client, db, lab):
    """An engineer asked about (through a former Admin) cannot decide their own deletion, and the database's
    CHECK refuses a decision by the Admin who asked or by the account, even if the API were bypassed."""
    request = ask(client, lab, "eng2").json()                    # eng2 is the account; it is disabled now
    with db.begin() as conn:
        for decided_by in ("admin1", "eng2"):
            with pytest.raises(IntegrityError):
                with conn.begin_nested():
                    conn.execute(insert(account_deletion_decision).values(
                        request_id=request["request_id"], decided_by=decided_by, decision="approved",
                        requested_by="admin1", username="eng2"))


def test_one_refusal_ends_the_request_and_the_admin_may_enable_the_account_again(client, db, lab):
    tokens = lab["tokens"]
    request = ask(client, lab, "analyst1").json()
    target = lab["id"]["analyst1"]
    waiting = client.post(f"/admin/users/{target}/enable", headers=tokens["admin1"])
    assert waiting.status_code == 409 and "waits for approval" in waiting.json()["detail"]
    client.post(f"/account-deletions/{request['request_id']}/approve", headers=tokens["eng1"])
    refused = client.post(f"/account-deletions/{request['request_id']}/refuse", headers=tokens["eng2"])
    assert refused.status_code == 200
    assert (refused.json()["status"], refused.json()["refused_by"], refused.json()["approvals"]) == \
        ("Refused", "eng2", 1)
    assert row(db, "analyst1")["deleted_at"] is None and not row(db, "analyst1")["is_active"]
    enabled = client.post(f"/admin/users/{target}/enable", headers=tokens["admin1"])
    assert enabled.status_code == 200 and enabled.json()["is_active"]
    assert login(client, username="analyst1").status_code == 200
    again = ask(client, lab, "analyst1", by="admin2")                       # a new request may come later
    assert again.status_code == 201 and again.json()["request_id"] != request["request_id"]
    listed = client.get("/account-deletions", headers=tokens["auditor1"]).json()
    assert [r["status"] for r in listed] == ["Waits for approval", "Refused"]   # newest first


def test_an_engineer_reads_only_the_requests_that_wait_for_them(client, db, lab):
    """DC-64 (23 Nov, the student): an engineer sees only what waits for their own decision; the Admin and the
    Auditor see every request, decided or not."""
    tokens = lab["tokens"]
    first = ask(client, lab).json()                                    # intern1
    second = ask(client, lab, "analyst1", by="admin2").json()
    read = lambda name: [r["request_id"] for r in client.get("/account-deletions", headers=tokens[name]).json()]
    assert read("eng1") == read("eng2") == [second["request_id"], first["request_id"]]
    client.post(f"/account-deletions/{first['request_id']}/approve", headers=tokens["eng1"])
    assert read("eng1") == [second["request_id"]]                     # approved: no longer waits for eng1
    assert read("eng2") == [second["request_id"], first["request_id"]]
    client.post(f"/account-deletions/{first['request_id']}/approve", headers=tokens["eng2"])
    client.post(f"/account-deletions/{second['request_id']}/refuse", headers=tokens["eng1"])
    assert read("eng1") == read("eng2") == read("eng3") == []          # deleted and refused: an engineer sees none
    assert read("auditor1") == read("admin1") == [second["request_id"], first["request_id"]]
    statuses = [r["status"] for r in client.get("/account-deletions", headers=tokens["admin2"]).json()]
    assert statuses == ["Refused", "Deleted"]


# --------------------------------------------------------------------------- the dashboard

def test_the_dashboard_hides_deleted_accounts_and_gives_engineers_the_task(client, db, lab):
    from dashboard import logic
    from tests.test_dashboard import signed_in
    request = ask(client, lab).json()
    view = logic.home_view(signed_in(db, "eng1"))
    task = {"text": "Deleting the account intern1, asked by admin1, waits for your approval: 0 of 2 so far.",
            "page": "deletions"}
    assert task in view["tasks"]
    client.post(f"/account-deletions/{request['request_id']}/approve", headers=lab["tokens"]["eng1"])
    assert not any(t["page"] == "deletions" for t in logic.home_view(signed_in(db, "eng1"))["tasks"])
    assert any(t["page"] == "deletions" for t in logic.home_view(signed_in(db, "eng2"))["tasks"])
    accounts = signed_in(db, "admin1").get("/admin/users")
    assert next(r for r in logic.account_rows(accounts, "admin1") if r["username"] == "intern1")["status"] == \
        "Deletion waits for approval"
    client.post(f"/account-deletions/{request['request_id']}/approve", headers=lab["tokens"]["eng2"])
    accounts = signed_in(db, "admin1").get("/admin/users")
    assert "intern1" not in {r["username"] for r in logic.account_rows(accounts, "admin1")}
    assert dict(logic.account_figures(accounts))["Deleted"] == "1"
    page = logic.deletions_view(signed_in(db, "auditor1"))
    assert (page["waiting"], page["deleted"], page["refused"]) == (0, 1, 0)
    shown = logic.deletion_rows(page["requests"])[0]
    assert (shown["account"], shown["asked_by"], shown["status"], shown["approvals"], shown["approved_by"]) == \
        ("intern1", "admin1", "Deleted", "2 of 2", "eng1, eng2")
    assert list(shown) == logic.DELETION_COLUMNS


def test_who_may_still_decide_a_request_on_the_page():
    from dashboard import logic
    waiting = {"status": "Waits for approval", "approved_by": ["eng1"], "requested_by": "admin1",
               "username": "eng4"}
    assert logic.can_decide_deletion(waiting, "eng2")
    assert not logic.can_decide_deletion(waiting, "eng1")                  # approved already
    assert not logic.can_decide_deletion(waiting, "eng4")                  # the account itself
    assert not logic.can_decide_deletion({**waiting, "status": "Deleted"}, "eng2")
    hostile = logic.deletion_rows([{"request_id": 1, "username": "=cmd", "requested_by": "admin1",
                                    "requested_at": "2026-11-23T05:00:00Z", "status": "Refused", "approvals": 0,
                                    "approved_by": [], "refused_by": "eng2", "decided_at": "2026-11-23T06:00:00Z"}])
    assert hostile[0]["account"] == "'=cmd"
    shown = logic.rows(hostile, logic.DELETION_COLUMNS)[0]                   # what table() puts on the screen
    assert (shown["asked_at"], shown["decided_at"]) == ("2026-11-23 08:00", "2026-11-23 09:00")   # once (DC-65)
    waiting = logic.rows(logic.deletion_rows([{**{"request_id": 2, "username": "eng4", "requested_by": "admin1",
                                                   "requested_at": "2026-11-23T06:32:00Z", "status": "Deleted",
                                                   "approvals": 2, "approved_by": ["eng2", "eng3"],
                                                   "refused_by": None, "decided_at": "2026-11-23T06:33:00Z"}}]),
                         logic.DELETION_COLUMNS)[0]
    assert (waiting["asked_at"], waiting["decided_at"]) == ("2026-11-23 09:32", "2026-11-23 09:33")   # not 12:33


# --------------------------------------------------------------------------- the pages (Streamlit)

class DeletionApi:
    """Answers the two pages; records what they send."""

    def __init__(self, username="eng2", role="RAN Engineer", answer=None):
        from tests.test_dashboard import permissions_of
        self.me = {"username": username, "role": role, "permissions": permissions_of(role)}
        self.calls, self.answer = [], answer or {"status": "Waits for approval", "approvals": 1}

    def can(self, permission):
        return permission in self.me["permissions"]

    def get(self, path, **params):
        assert path == "/account-deletions", path
        return [{"request_id": 4, "user_id": 9, "username": "eng4", "requested_by": "admin1",
                 "requested_at": "2026-11-23T05:00:00Z", "status": "Waits for approval", "approvals": 1,
                 "approved_by": ["eng1"], "refused_by": None, "decided_at": None}]

    def post(self, path, body=None, timeout=None):
        self.calls.append((path, body))
        return self.answer


def deletions_page():
    from dashboard import views
    views.deletions_page()


def delete_form():
    import streamlit as st
    from dashboard import views
    views.delete_form(st.session_state["account"], "eng4")


def test_an_engineer_approves_on_the_page_only_with_the_box_ticked():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(deletions_page, default_timeout=30)
    fake = DeletionApi(answer={"status": "Deleted", "approvals": 2})
    page.session_state["api"] = fake
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Account deletions"]
    assert not page.metric                                  # an engineer sees what waits for them, no figures (DC-64)
    assert list(page.dataframe[0].value.columns) == ["request", "account", "asked_by", "asked_at", "approvals"]
    assert page.dataframe[0].value["approvals"].tolist() == ["1 of 2"]
    auditor = testing.AppTest.from_function(deletions_page, default_timeout=30)   # the Auditor: everything
    auditor.session_state["api"] = DeletionApi(username="auditor1", role="Auditor")
    auditor.run()
    assert {m.label: m.value for m in auditor.metric} == {"Waiting": "1", "Deleted": "0", "Refused": "0"}
    assert "decided_at" in auditor.dataframe[0].value.columns

    choice = testing.AppTest.from_function(decide, default_timeout=30)    # a selected row: its approve form
    choice.session_state["api"] = fake
    choice.session_state["request"] = DeletionApi().get("/account-deletions")[0]
    choice.run()
    assert [b.label for b in choice.button] == ["Approve", "Refuse"]
    choice.button[0].click().run()
    assert "Tick the box first" in choice.warning[0].value and fake.calls == []
    choice.checkbox[0].check()                                          # ticked and sent with the form
    choice.button[0].click().run()
    assert fake.calls == [("/account-deletions/4/approve", None)]
    own = testing.AppTest.from_function(decide, default_timeout=30)        # eng1 approved already: nothing to do
    own.session_state["api"] = DeletionApi(username="eng1")
    own.session_state["request"] = DeletionApi().get("/account-deletions")[0]
    own.session_state["me"] = "eng1"
    own.run()
    assert not own.button and "cannot decide" in own.info[0].value


def decide():
    import streamlit as st
    from dashboard import views
    views.decide_deletion(st.session_state["request"], st.session_state.get("me", "eng2"))


def test_the_admin_asks_to_delete_only_with_the_box_ticked():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(delete_form, default_timeout=30)
    fake = DeletionApi(username="admin1", role="Admin")
    page.session_state["api"], page.session_state["account"] = fake, {"user_id": 9, "username": "eng4"}
    page.run()
    assert [b.label for b in page.button] == ["Ask to delete"]
    page.button[0].click().run()
    assert "Tick the box first" in page.warning[0].value and fake.calls == []
    page.checkbox[0].check()
    page.button[0].click().run()
    assert fake.calls == [("/admin/users/9/delete-request", None)]
    waiting = testing.AppTest.from_function(delete_form, default_timeout=30)
    waiting.session_state["api"] = fake
    waiting.session_state["account"] = {"user_id": 9, "username": "eng4", "deletion_waiting": True}
    waiting.run()
    assert not waiting.button and "waits for two RAN Engineers" in waiting.info[0].value

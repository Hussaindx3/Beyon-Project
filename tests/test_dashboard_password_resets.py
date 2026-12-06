""""Forgot your password?" on the dashboard (DC-68, TC-74).

The sign-in page tells the Admins and shows the API's one answer; the Admin sees the requests on "Accounts and
devices" (waiting first), with the lab server's command for a waiting one or Dismiss (box ticked first), never their
own; Home tells the Admin how many people wait. Against the real API where it matters.
"""
from pathlib import Path

import pytest

from app.password_resets import ANSWER
from dashboard import logic
from dashboard.client import Api, ApiError
from tests.test_auth import PASSWORD, client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import signed_in
from tests.test_dashboard_admin import RESETS, AdminApi
from tests.test_rbac import people  # noqa: F401

DASHBOARD = Path(__file__).resolve().parents[1] / "frontend" / "dashboard"


# --------------------------------------------------------------------------- data (no Streamlit)

def test_rows_put_the_waiting_requests_first_and_the_own_one_is_not_offered():
    rows = logic.reset_rows(RESETS + [{**RESETS[1], "request_id": 6, "username": "=cmd|' /c calc'!A0"}])
    assert [(r["request"], r["status"]) for r in rows] == [(6, "Waiting"), (5, "Waiting"), (4, "Password given")]
    assert rows[0]["account"].startswith("'")                          # formula text neutralised
    assert [r["request_id"] for r in logic.waiting_resets(RESETS, "eng4")] == []      # SoD-4
    assert [r["request_id"] for r in logic.waiting_resets(RESETS, "admin1")] == [5]
    assert logic.reset_command("eng4") == "docker compose exec api python -m app.users reset --username eng4"
    assert [logic.valid_username(n) for n in ("eng4", "a.b_c-1", "ab", "bad name", "x" * 51, "")] == \
        [True, True, False, False, False, False]


def test_home_tells_the_admin_and_the_request_closes_with_the_reset(client, db, people):
    anyone = Api(base_url="", http=client, client_ip="203.0.113.9", timeout=None)
    assert anyone.forgot_password("intern1") == ANSWER
    assert anyone.forgot_password("nobody9") == ANSWER                  # the same sentence for every name
    admin = signed_in(db, "admin1")
    tasks = [t for t in logic.home_view(admin)["tasks"] if t["page"] == "admin"]
    assert [t["text"] for t in tasks] == ["1 person forgot their password: check it is them, then give a "
                                          "temporary password in person."]
    view = logic.admin_view(admin)
    [waiting] = logic.waiting_resets(view["resets"], "admin1")
    intern = next(a for a in view["accounts"] if a["username"] == "intern1")
    admin.post(f"/admin/users/{intern['user_id']}/reset-password")
    assert [r["status"] for r in logic.admin_view(admin)["resets"]] == ["Password given"]
    assert not [t for t in logic.home_view(admin)["tasks"] if t["page"] == "admin"]
    engineer = signed_in(db, "eng1")
    assert not [t for t in logic.home_view(engineer)["tasks"] if t["page"] == "admin"]   # only the Admin is told


# --------------------------------------------------------------------------- the pages

def test_the_sign_in_page_tells_an_admin_and_shows_the_apis_answer(monkeypatch):
    testing = pytest.importorskip("streamlit.testing.v1")
    asked = []

    def forgot(self, username):
        asked.append((username, self.token))
        if username == "busy1":
            raise ApiError(429, "Too many requests")
        return ANSWER

    monkeypatch.setattr(Api, "forgot_password", forgot)
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.run()

    def tell(name):                                   # typed and sent with the form, in one run
        page.text_input[2].input(name)
        next(b for b in page.button if b.label == "Tell an Admin").click()
        page.run()

    tell("bad name")
    assert "3 to 50 letters" in page.error[0].value and asked == []
    tell("  intern1 ")
    assert asked == [("intern1", None)] and page.success[0].value == ANSWER     # no token: nobody is signed in
    tell("busy1")
    assert "Too many requests from here" in page.error[0].value and not page.exception


def reset_for():
    import streamlit as st
    from dashboard import views
    views.reset_actions(st.session_state["request"], "admin1")


def test_a_waiting_request_shows_the_command_and_dismiss_needs_the_box():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(reset_for, default_timeout=30)
    fake = AdminApi()
    page.session_state["api"], page.session_state["request"] = fake, RESETS[1]
    page.run()
    assert page.code[0].value.endswith("app.users reset --username eng4")
    page.button[0].click().run()
    assert "Tick the box first" in page.warning[0].value and fake.calls == []
    page.checkbox[0].check()                          # ticked and sent with the form
    page.button[0].click().run()
    assert fake.calls == [("/admin/password-resets/5/dismiss", None)]


def test_a_closed_or_own_request_offers_nothing():
    testing = pytest.importorskip("streamlit.testing.v1")
    for request, expected in ((RESETS[0], "closed"), ({**RESETS[1], "username": "admin1"}, "your own request")):
        page = testing.AppTest.from_function(reset_for, default_timeout=30)
        page.session_state["api"], page.session_state["request"] = AdminApi(), request
        page.run()
        shown = " ".join([c.value for c in page.caption] + [i.value for i in page.info])
        assert expected in shown and not page.button and not page.code

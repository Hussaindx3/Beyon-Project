"""The audit log explorer (DC-41): GET /audit/events with more filters, GET /audit/summary, GET /audit/events/{id}
(an event's own seal and its link to the one before), and the "Audit log" page."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import update

from app import audit
from app.schema import audit_event
from dashboard import logic
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import permissions_of, signed_in
from tests.test_rbac import people, token_for  # noqa: F401


@pytest.fixture
def log(db):
    """Five events: two logins, a refused request, a percent sign in a message, a device report."""
    for severity, message in [("INFO", "login_success username=eng1"), ("INFO", "login_success username=eng2"),
                              ("WARNING", "access_denied route=/admin/users username=eng1"),
                              ("INFO", "export_done rows=100% username=eng1"),
                              ("WARNING", "guard_file_blocked device=BTC-LT-0412 kind=exe username=guard:BTC-LT-0412")]:
        audit.append_event(db, severity, message)
    return db


def events(client, who, **params):
    response = client.get("/audit/events", params={"limit": 100, **params},
                          headers=bearer(token_for(client, who)))
    assert response.status_code == 200, response.text
    return [e["message"] for e in response.json()["items"]]


# --------------------------------------------------------------------------- through the API

def test_events_are_filtered_by_severity_user_words_and_period(client, people, log):
    assert events(client, "auditor1", severity="WARNING", contains="access_denied") == [
        "access_denied route=/admin/users username=eng1"]
    assert events(client, "auditor1", username="guard:BTC-LT-0412")[0].startswith("guard_file_blocked")
    assert events(client, "auditor1", contains="rows=100") == ["export_done rows=100% username=eng1"]
    assert events(client, "auditor1", contains="0_") == []          # "_" is not a wildcard ("00" would match it)
    later = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    assert events(client, "auditor1", since=later) == []
    for bad in ({"contains": "a'; drop"}, {"contains": "%"}, {"severity": "DEBUG"}, {"since": "-1"},
                {"since": "2026-13-40"}):                                     # a number is not a moment (1969)
        assert client.get("/audit/events", params=bad,
                          headers=bearer(token_for(client, "auditor1"))).status_code == 422


def test_the_summary_counts_the_period_by_severity_type_and_bahrain_day(client, people, log):
    summary = client.get("/audit/summary?days=7", headers=bearer(token_for(client, "admin1"))).json()
    assert summary["total"] >= 5 and summary["warnings"] >= 2
    assert summary["by_type"]["login_success"] >= 2 and list(summary["by_type"])[0] == max(
        summary["by_type"], key=summary["by_type"].get)                           # most frequent first
    assert len(summary["by_day"]) in (7, 8) and sum(d["events"] for d in summary["by_day"]) == summary["total"]
    assert client.get("/audit/summary?days=91", headers=bearer(token_for(client, "admin1"))).status_code == 422


def test_an_events_link_shows_if_it_or_its_place_in_the_chain_was_changed(client, people, log):
    token = bearer(token_for(client, "auditor1"))
    newest = client.get("/audit/events?limit=100", headers=token).json()["items"]
    target = next(e for e in newest if e["event_type"] == "access_denied")["event_id"]
    shown = client.get(f"/audit/events/{target}", headers=token).json()
    assert shown["link"] == "intact" and shown["previous_event_id"] == target - 1 and len(shown["event_hash"]) == 64
    with log.connect() as conn:                                                   # someone edits the database
        conn.execute(update(audit_event).where(audit_event.c.event_id == target).values(message="nothing happened"))
        conn.commit()
    assert client.get(f"/audit/events/{target}", headers=token).json()["link"] == "broken"
    assert client.get(f"/audit/events/{target + 1}", headers=token).json()["link"] == "intact"   # its own seal
    with log.connect() as conn:
        conn.execute(update(audit_event).where(audit_event.c.event_id == target + 1).values(key_id="old"))
        conn.commit()
    assert client.get(f"/audit/events/{target + 1}", headers=token).json()["link"] == "unknown_key"
    assert client.get("/audit/events/999999", headers=token).status_code == 404
    assert client.get(f"/audit/events/{target}", headers=bearer(token_for(client, "eng1"))).status_code == 403


# --------------------------------------------------------------------------- shaped for the page

def test_the_newest_chain_check_wins_and_typed_filters_are_looked_at_first():
    verified = [{"event_id": 4, "event_type": "audit_chain_verified", "occurred_at": "x", "username": "system:jobs"}]
    broken = [{"event_id": 9, "event_type": "audit_chain_broken", "occurred_at": "y", "username": "auditor1"}]
    assert logic.chain_state(verified, broken)["state"] == "Broken"
    assert logic.chain_state(verified, [])["state"] == "Intact" and logic.chain_state([], [])["at"] is None
    assert logic.audit_filter_problem("eng1", "sites") is None
    assert "user name" in logic.audit_filter_problem("eng 1", "")
    assert "letters" in logic.audit_filter_problem("", "a'; drop")


def test_the_page_data_comes_from_the_api_as_the_auditor(client, db, people, log):
    view = logic.audit_view(signed_in(db, "auditor1"), 7, severity="WARNING")
    assert view["total"] == len(view["events"]) >= 2 and {e["severity"] for e in view["events"]} == {"WARNING"}
    assert view["summary"]["total"] >= 5 and view["chain"]["state"] in ("Intact", "Not checked yet")


# --------------------------------------------------------------------------- the page

SUMMARY = {"since": "2026-10-19T12:00:00Z", "until": "2026-10-26T12:00:00Z", "total": 40, "warnings": 3, "users": 4,
           "by_severity": {"INFO": 37, "WARNING": 3}, "by_type": {"login_success": 30, "access_denied": 3},
           "by_day": [{"day": "2026-10-25", "events": 10, "warnings": 1}, {"day": "2026-10-26", "events": 30,
                                                                          "warnings": 2}]}
EVENT = {"event_id": 12, "occurred_at": "2026-10-26T06:00:00Z", "severity": "WARNING", "event_type": "access_denied",
         "username": "eng1", "message": "=access_denied route=/admin/users username=eng1"}


class AuditApi:
    def __init__(self, link="intact"):
        self.me = {"username": "auditor1", "role": "Auditor", "permissions": permissions_of("Auditor")}
        self.link = link

    def can(self, permission):
        return permission in self.me["permissions"]

    def get(self, path, **params):
        if path == "/audit/summary":
            return SUMMARY
        if path == "/audit/events":
            if params.get("event_type") == "audit_chain_verified":
                return {"total": 1, "items": [{"event_id": 3, "event_type": "audit_chain_verified",
                                               "occurred_at": "2026-10-26T05:00:00Z", "username": "system:jobs"}]}
            if params.get("event_type") == "audit_chain_broken":
                return {"total": 0, "items": []}
            return {"total": 1, "items": [EVENT]}
        return {**EVENT, "key_id": "a1", "prev_hash": "a" * 64, "event_hash": "b" * 64, "previous_event_id": 11,
                "link": self.link}


def audit_page():
    from dashboard import views
    views.audit_page()


def link_of():
    import streamlit as st
    from dashboard import views
    views.event_link(st.session_state["link"])


def test_the_page_shows_the_period_the_chain_the_days_and_the_events():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(audit_page, default_timeout=30)
    page.session_state["api"] = AuditApi()
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Audit log"]
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Events"], shown["Warnings and errors"], shown["Chain"]) == ("40", "3", "Intact")
    assert page.dataframe[0].value["event_type"].tolist() == ["login_success", "access_denied"]
    assert page.dataframe[1].value["message"].tolist() == ["'" + EVENT["message"]]     # a formula is only text
    page.text_input(key="audit-user").input("eng 1").run()
    assert "user name" in page.warning[0].value                                    # refused before any request


def test_a_broken_link_is_said_plainly_and_hashes_are_shortened():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(link_of, default_timeout=30)
    page.session_state["link"] = AuditApi("broken").get("/audit/events/12")
    page.run()
    assert {m.label: m.value for m in page.metric}["Link"] == "Broken"
    assert "was changed after it was written" in page.error[0].value
    assert any(t.value.endswith("bbbbbbbbbbbb…") for t in page.text)

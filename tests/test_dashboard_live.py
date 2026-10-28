"""Live panels (DC-43): the newest warnings on the Security page and the newest events on the Audit log page, read
again on their own while a switch is on (a Streamlit fragment), as the signed-in user.

Named test_dashboard_* so it runs after test_behaviour on Windows, like the other AppTest page tests."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from dashboard import logic
from dashboard.client import SessionExpired
from tests.test_dashboard import permissions_of
from tests.test_dashboard_audit import AuditApi
from tests.test_ids_import import SecurityApi

VIEWS = Path(__file__).resolve().parent.parent / "frontend" / "dashboard" / "views.py"


def event(event_id: int, severity: str = "WARNING") -> dict:
    return {"event_id": event_id, "occurred_at": "2026-10-28T06:00:00Z", "severity": severity,
            "event_type": "access_denied", "username": "eng1", "message": f"access_denied number={event_id}"}


class Source:
    """An API whose newest events are set by the test, recording what was asked."""

    def __init__(self, ids):
        self.ids, self.asked = list(ids), []

    def get(self, path, **params):
        self.asked.append((path, params))
        return {"total": len(self.ids), "items": [event(i) for i in sorted(self.ids, reverse=True)][:params["limit"]]}


# --------------------------------------------------------------------------- the data

def test_a_live_panel_reads_the_newest_ten_and_counts_what_arrived_since_it_was_switched_on():
    source = Source([3, 4, 5])
    at = datetime(2026, 10, 28, 6, 15, 42, tzinfo=timezone.utc)
    first = logic.live_view(source, "security", None, now=at)
    assert source.asked == [("/security/events", {"limit": 10})]
    assert (first["newest_id"], first["new"], first["read_at"]) == (5, "0", "09:15:42")       # Bahrain time
    source.ids += [6, 7]
    assert logic.live_view(source, "security", seen_up_to=5)["new"] == "2"
    source.ids += list(range(8, 30))
    assert logic.live_view(source, "audit", seen_up_to=5)["new"] == "10 or more"             # only ten are read
    assert source.asked[-1] == ("/audit/events", {"limit": 10})
    assert logic.live_view(Source([]), "audit")["newest_id"] is None


def test_the_panel_refreshes_itself_and_only_while_switched_on():
    code = VIEWS.read_text(encoding="utf-8")
    assert "@st.fragment(run_every=logic.LIVE_SECONDS)\ndef live_panel(" in code
    assert 5 <= logic.LIVE_SECONDS <= 60 and logic.LIVE_ROWS == 10
    assert "st.cache" not in code                                                # still nothing kept between users


# --------------------------------------------------------------------------- the pages (Streamlit installed)

class LiveAudit(AuditApi):
    def __init__(self):
        super().__init__()
        self.newest, self.live_reads = 12, 0

    def get(self, path, **params):
        if path == "/audit/events" and params == {"limit": logic.LIVE_ROWS}:
            self.live_reads += 1
            return {"total": self.newest, "items": [event(i, "INFO") for i in range(self.newest, 0, -1)][:10]}
        return super().get(path, **params)


class ExpiringSecurity(SecurityApi):
    def get(self, path, **params):
        if path == "/security/events" and params == {"limit": logic.LIVE_ROWS}:
            raise SessionExpired(401, "Session expired")
        return super().get(path, **params)


def audit_page_alone():
    from dashboard import views
    views.audit_page()


def security_page_or_sign_in():
    import streamlit as st
    from dashboard import views
    if "api" not in st.session_state:
        st.title("Sign in")
        return
    views.security_page()


def test_the_audit_log_reads_nothing_live_until_switched_on_then_counts_new_events():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(audit_page_alone, default_timeout=30)
    api = page.session_state["api"] = LiveAudit()
    page.run()
    assert not page.exception and api.live_reads == 0                           # off by default
    page.toggle(key="live-audit").set_value(True).run()
    assert api.live_reads == 1 and "Newest events, live" in [s.value for s in page.subheader]
    assert {m.label: m.value for m in page.metric}["New since switched on"] == "0"
    live = next(d.value for d in page.dataframe if "event_id" in d.value.columns and len(d.value) == 10)
    assert live["event_id"].tolist()[0] == 12
    api.newest = 14                                                                # two events arrive
    page.run()
    assert {m.label: m.value for m in page.metric}["New since switched on"] == "2"
    page.toggle(key="live-audit").set_value(False).run()
    assert "live-audit-seen" not in page.session_state and "Newest events, live" not in [
        s.value for s in page.subheader]


def test_an_ended_session_in_the_live_panel_goes_back_to_sign_in():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(security_page_or_sign_in, default_timeout=30)
    page.session_state["api"] = ExpiringSecurity()
    page.run()
    assert not page.exception and "Live: show new warnings as they arrive" in [t.label for t in page.toggle]
    page.toggle(key="live-security").set_value(True).run()
    assert not page.exception and "api" not in page.session_state
    assert [t.value for t in page.title] == ["Sign in"]


def test_the_live_panel_is_offered_to_the_roles_of_those_pages_only():
    for role in ("Auditor", "Admin"):
        assert {"dashboard:security", "audit:read"} <= set(permissions_of(role))
    assert "audit:read" not in permissions_of("Intern") and "dashboard:security" not in permissions_of("Intern")

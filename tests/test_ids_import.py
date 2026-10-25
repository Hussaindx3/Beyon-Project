"""Suricata's alerts into the audit chain and the dashboard (backend/app/ids_import.py, SB-11; phase 3, step 3.4)."""
import json

import pytest
from sqlalchemy import select

from app import audit, ids_import
from app.schema import audit_event, security_finding
from dashboard import logic
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_dashboard import signed_in
from tests.test_rbac import people  # noqa: F401


def alert(sid, signature, src, dst, at="2026-10-22T10:32:52.481516+0000", **extra):
    return json.dumps({"timestamp": at, "event_type": "alert", "src_ip": src, "src_port": 8000, "dest_ip": dst,
                       "dest_port": 39986, "alert": {"signature_id": sid, "signature": signature}, **extra})


NGINX, API = "172.19.0.3", "172.19.0.4"
EVE = [
    alert(9100003, "RAN-LAB many failed sign-ins", API, NGINX,
          payload_printable='{"detail":"Invalid username or password"}', http={"http_user_agent": "SECRET-AGENT"}),
    alert(9100004, "RAN-LAB API documentation requested", NGINX, API, at="2026-10-22T10:32:53.1+0000",
          payload_printable="GET /docs HTTP/1.1\r\nCookie: session=SECRET-COOKIE"),
    alert(9100004, "RAN-LAB API documentation requested", NGINX, API, at="2026-10-22T10:32:52.9+0000"),
    alert(9100005, "RAN-LAB many unknown paths requested (path scan)", API, NGINX, at="2026-10-22T10:32:55.0+0000"),
    alert(2210045, "SURICATA STREAM Packet with invalid ack", NGINX, API),            # the engine's own noise
    json.dumps({"timestamp": "2026-10-22T10:32:52.1+0000", "event_type": "http", "http": {"url": "/docs"}}),
    alert(9100004, "RAN-LAB API documentation requested", "not-an-address", API),     # damaged
    "{not json",
    "",
]


# --------------------------------------------------------------------------- reading eve.json

def test_alerts_are_grouped_by_rule_and_addresses_and_keep_nothing_of_the_traffic():
    groups, counted = ids_import.read_alerts(EVE)
    assert [(g.sid, g.src, g.dst, g.count) for g in groups] == [
        (9100003, API, NGINX, 1), (9100004, NGINX, API, 2), (9100005, API, NGINX, 1)]
    assert groups[1].first.isoformat() == "2026-10-22T10:32:52+00:00"                 # the earlier of the two
    assert groups[2].rule == "RAN-LAB_many_unknown_paths_requested_(path_scan)"
    assert counted == {"alerts": 4, "engine_events": 1, "unreadable": 2}
    assert "SECRET" not in repr(groups)
    assert groups[0].key != groups[1].key and groups[0].key == ids_import.read_alerts(EVE)[0][0].key   # stable


def test_a_rule_name_cannot_add_fields_to_the_audit_event():
    name = ids_import._rule_name('x" username=admin1 key=0123456789abcdef sid=1')
    assert "=" not in name and " " not in name and '"' not in name


@pytest.mark.parametrize("name", ["../../run/secrets", "live/../lib", "lib", "", "-live", "a" * 81, "C:\\data"])
def test_only_a_result_folder_name_is_accepted_never_a_path(tmp_path, name):
    with pytest.raises(ids_import.ImportProblem):
        ids_import.eve_file(name, tmp_path)


def test_missing_and_too_large_results_are_refused(tmp_path, monkeypatch):
    with pytest.raises(ids_import.ImportProblem, match="No Suricata results"):
        ids_import.eve_file("live", tmp_path)
    (tmp_path / "live").mkdir()
    (tmp_path / "live" / "eve.json").write_text("\n".join(EVE), encoding="utf-8")
    assert ids_import.eve_file("live", tmp_path) == tmp_path / "live" / "eve.json"
    monkeypatch.setattr(ids_import, "MAX_BYTES", 100)
    with pytest.raises(ids_import.ImportProblem, match="larger than"):
        ids_import.eve_file("live", tmp_path)


# --------------------------------------------------------------------------- into the chain and the dashboard

def test_alerts_enter_the_audit_chain_once_and_become_network_findings_on_the_dashboard(client, db, people):
    groups, counted = ids_import.read_alerts(EVE)
    with db.connect() as conn:
        first = ids_import.import_alerts(conn, groups, counted, "live")
        again = ids_import.import_alerts(conn, groups, counted, "live")
        events = conn.execute(select(audit_event).where(audit_event.c.event_type == "ids_alert")).mappings().all()
        findings = conn.execute(select(security_finding).where(security_finding.c.detector_id == "SB-11")
                                .order_by(security_finding.c.finding_id)).mappings().all()
        assert audit.verify_chain(conn)["valid"]                                     # evidence like any other
    assert (first["imported"], first["new_findings"], first["engine_events"]) == (3, 3, 1)
    assert (again["imported"], again["already_imported"], again["new_findings"]) == (0, 3, 0)   # never twice
    assert len(events) == 3 and {(e["username"], e["severity"]) for e in events} == {("system:ids", "WARNING")}
    assert not any("SECRET" in e["message"] or "Cookie" in e["message"] for e in events)
    assert {f["subject"] for f in findings} == {"system"} and {f["score"] for f in findings} == {50}
    assert findings[1]["message"] == ('Suricata rule 9100004 "RAN-LAB API documentation requested": 2 alerts '
                                      f"between {NGINX} and {API}, first at 2026-10-22T10:32:52Z (live)")

    view = logic.security_view(signed_in(db, "auditor1"))
    network = [f for f in view["findings"] if f["source"] == "Network (Suricata)"]
    assert len(network) == 3 and view["network_open"] == 3
    assert all(f["source"] == "Audit log" for f in view["findings"] if f["detector_id"] != "SB-11")
    assert "system" not in {r["username"] for r in view["risks"]}                  # not about a person
    assert any(e["event_type"] == "ids_alert" for e in view["events"])              # in "Recent warnings" too


def test_only_the_import_itself_can_raise_a_network_finding():
    from app.behaviour import analyse, load_rules, to_events
    from datetime import datetime, timezone
    at = datetime(2026, 10, 22, 10, 33, tzinfo=timezone.utc)
    message = "ids_alert sid=9100003 rule=x alerts=1 src=1.2.3.4 dst=5.6.7.8 first=x sensor=live key=0123456789abcdef"
    rows = [{"event_id": 1, "occurred_at": at, "event_type": "ids_alert", "username": "eng1",
             "message": message + " username=eng1"},
            {"event_id": 2, "occurred_at": at, "event_type": "ids_alert", "username": "system:ids",
             "message": message + " username=system:ids"}]
    found = [(f.detector_id, f.first_event_id) for f in analyse(to_events(rows), load_rules())]
    assert found == [("SB-11", 2)]


# --------------------------------------------------------------------------- the Security page (Streamlit installed)

NETWORK = {"finding_id": 7, "detector_id": "SB-11", "detector_name": "Network alert (Suricata)", "subject": "system",
           "score": 50, "occurred_at": "2026-10-22T10:33:01Z", "status": "open", "triaged_by": None,
           "message": f'Suricata rule 9100003 "RAN-LAB many failed sign-ins": 1 alert between {API} and {NGINX}'}
AUDIT = {**NETWORK, "finding_id": 6, "detector_id": "SB-01", "detector_name": "Failed sign-in burst", "subject": "eng1",
         "score": 40, "message": "5 failed sign-ins within 2 minutes"}


class SecurityApi:
    def __init__(self):
        from tests.test_dashboard import permissions_of
        self.me = {"username": "auditor1", "role": "Auditor", "permissions": permissions_of("Auditor")}

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        return {"/security/risk": [{"username": "eng1", "risk": 40, "level": "Medium", "findings": 1,
                                    "detectors": ["SB-01"]}],
                "/security/findings": {"total": 2, "items": [NETWORK, AUDIT]},
                "/security/events": {"total": 0, "items": []}, "/integrity/checks": []}[path]


def security_page_alone():
    from dashboard import views
    views.security_page()


def test_the_security_page_shows_the_network_next_to_the_audit_log():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(security_page_alone, default_timeout=30)
    page.session_state["api"] = SecurityApi()
    page.run()
    assert not page.exception
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Open findings"], shown["Open network alerts"]) == ("2", "1")
    findings = next(d.value for d in page.dataframe if "source" in d.value.columns)
    assert list(findings["source"]) == ["Network (Suricata)", "Audit log"]
    source = next(s for s in page.selectbox if s.label == "Source")
    source.select("Network (Suricata)").run()
    findings = next(d.value for d in page.dataframe if "source" in d.value.columns)
    assert list(findings["finding_id"]) == [7]

"""One issue in full (GET /validation/issues/{id}; DC-36): its rule, the record as uploaded beside the trusted data
now, both masked for the role, the other issues on that record and its corrections; and how the page shows it."""
import pytest

from dashboard import logic
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import NAMES, dataset, lab, propose  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people  # noqa: F401


def detail(client, lab, who, issue_id):
    return client.get(f"/validation/issues/{issue_id}", headers=lab["tokens"][who])


def site_issues(client, lab, run_id=None):
    url = f"/validation/issues?run_id={run_id or lab['run']['run_id']}&table=sites&limit=100"
    return client.get(url, headers=lab["tokens"]["auditor1"]).json()["items"]


# --------------------------------------------------------------------------- through the API

def test_an_issue_comes_with_its_rule_its_record_and_what_else_is_wrong_with_that_record(client, lab):
    issue = site_issues(client, lab)[0]
    response = detail(client, lab, "eng1", issue["issue_id"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["issue"] == issue and (body["run_id"], body["batch_id"]) == (lab["run"]["run_id"], lab["batch_id"])
    assert isinstance(body["rule"]["blocks_publication"], bool) and body["rule"]["catalogue_version"]
    assert body["record"]["site_id"] == issue["record_id"] and body["copies"] >= 1
    assert body["trusted"] is None and body["trusted_integrity"] is None              # nothing published yet
    assert all(o["record_id"] == issue["record_id"] and o["issue_id"] != issue["issue_id"]
               for o in body["same_record"])
    assert detail(client, lab, "auditor1", issue["issue_id"]).status_code == 200      # auditors read it all


def test_sensitive_values_of_the_record_are_masked_by_the_api_for_each_role(client, lab):
    issue = site_issues(client, lab)[0]
    engineer = detail(client, lab, "eng1", issue["issue_id"]).json()["record"]
    analyst = detail(client, lab, "analyst1", issue["issue_id"]).json()["record"]
    if engineer["latitude"]:
        assert analyst["latitude"] == f"{float(engineer['latitude']):.2f}"            # about 1 km, not the mast
    for field in ("access_info", "landlord_name"):
        assert analyst[field] in (None, "", "(provided)")                            # only that it is filled in
    assert analyst["site_name"] == engineer["site_name"]                              # the rest as uploaded


def test_an_analyst_sees_only_their_own_corrections_of_the_record(client, lab):
    issue = site_issues(client, lab)[0]
    mine = propose(client, lab, "analyst1", table="sites", record_id=issue["record_id"], action="update",
                   field="site_name", proposed_value="Saar Test Site")
    theirs = propose(client, lab, "eng2", table="sites", record_id=issue["record_id"], action="update",
                     field="status", proposed_value="Active")
    assert mine.status_code == theirs.status_code == 201, (mine.text, theirs.text)
    seen = {who: [c["request_id"] for c in detail(client, lab, who, issue["issue_id"]).json()["corrections"]]
            for who in ("analyst1", "eng1", "auditor1")}
    assert seen["analyst1"] == [mine.json()["request_id"]]
    assert seen["eng1"] == seen["auditor1"] == [mine.json()["request_id"], theirs.json()["request_id"]]


def test_a_published_record_is_shown_as_it_is_in_the_trusted_data_with_its_seal_checked(client, lab, dataset):
    run = corrected_run(client, lab)
    assert publish(client, lab, run["run_id"]).status_code == 201
    files = [("files", (f"{n}.csv", (dataset / f"{n}.csv").read_bytes(), "text/csv")) for n in NAMES]
    batch = client.post("/datasets/upload", files=files, headers=lab["tokens"]["eng1"]).json()["batch_id"]
    again = client.post("/validation/runs", json={"batch_id": batch}, headers=lab["tokens"]["eng1"]).json()
    shown = [detail(client, lab, "eng1", i["issue_id"]).json() for i in site_issues(client, lab, again["run_id"])]
    published = [d for d in shown if d["trusted"] is not None]
    assert published, "some sites with issues that do not block publication were published"
    assert all(d["trusted_integrity"] == "verified" and d["trusted"]["site_id"] == d["issue"]["record_id"]
               for d in published)


def test_only_roles_that_read_validation_results_get_an_issue(client, lab, people):
    from tests.test_rbac import token_for
    from tests.test_auth import bearer
    issue = site_issues(client, lab)[0]
    assert client.get(f"/validation/issues/{issue['issue_id']}",
                      headers=bearer(token_for(client, "intern1"))).status_code == 403
    assert detail(client, lab, "eng1", 999_999).status_code == 404
    assert detail(client, lab, "eng1", 0).status_code == 422                          # not a valid ID


# --------------------------------------------------------------------------- on the page

DETAIL = {
    "run_id": 9, "batch_id": 7, "run_kind": "raw", "copies": 2, "trusted_integrity": "verified",
    "issue": {"issue_id": 31, "rule_id": "VR-02", "rule_name": "Coordinates inside Bahrain", "severity": "High",
              "dimension": "Validity", "table_name": "sites", "record_id": "BH-CAP-0001",
              "field": "latitude,longitude", "message": "=latitude 62.1 is outside Bahrain",
              "action": "Check the coordinates against the site survey.", "related_id": "", "status": "Open"},
    "rule": {"rule_id": "VR-02", "name": "Coordinates inside Bahrain", "dimension": "Validity", "severity": "High",
             "blocks_publication": True, "action": "Check the coordinates.", "catalogue_version": "1.3"},
    "record": {"site_id": "BH-CAP-0001", "site_name": "Saar", "latitude": "62.10", "longitude": "50.50",
               "status": "Active"},
    "trusted": {"site_id": "BH-CAP-0001", "site_name": "Saar", "latitude": "26.21", "longitude": "50.50",
                "status": "Active"},
    "same_record": [{"issue_id": 32, "rule_id": "VR-10", "rule_name": "Up to date", "severity": "Low",
                     "dimension": "Currentness", "table_name": "sites", "record_id": "BH-CAP-0001",
                     "field": "last_updated", "message": "Not updated for 400 days", "action": "Check it.",
                     "related_id": "", "status": "Open"}],
    "corrections": [{"request_id": 5, "status": "pending", "action": "update", "field": "latitude",
                     "proposed_by": "eng2", "decided_by": None}]}


def test_the_detail_is_shaped_for_the_page_without_streamlit():
    summary = logic.issue_summary(DETAIL)
    assert summary["figures"] == [("Severity", "High"), ("Dimension", "Validity"), ("Blocks publication", "Yes"),
                                  ("Status", "Open")]
    assert summary["helps"]["Dimension"] == logic.DIMENSIONS["Validity"] and "held back" in summary["held"]
    assert summary["copies"] == "This ID appears 2 times in the upload; the first is shown."
    assert summary["trusted_note"] is None
    rows = logic.issue_record_rows(DETAIL)
    assert [(r["field"], r["note"]) for r in rows] == [("latitude", "this issue, changed"), ("longitude", "this issue"),
                                                        ("site_id", ""), ("site_name", ""), ("status", "")]
    new = logic.issue_record_rows({**DETAIL, "trusted": None})
    assert all(r["trusted_now"] == "" and "changed" not in r["note"] for r in new)
    assert logic.issue_summary({**DETAIL, "trusted": None})["trusted_note"].startswith("Not in the trusted data yet")
    gone = logic.issue_summary({**DETAIL, "rule": {**DETAIL["rule"], "blocks_publication": None}})
    assert gone["figures"][2] == ("Blocks publication", "Unknown") and "no longer" in gone["held"]


def shown_detail():
    import streamlit as st
    from dashboard import views
    views.issue_detail(st.session_state["detail"])


def test_the_page_shows_the_issue_its_record_beside_the_trusted_data_and_what_else_is_open():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(shown_detail, default_timeout=30)
    page.session_state["detail"] = DETAIL
    page.run()
    assert not page.exception
    assert [m.label for m in page.metric] == ["Severity", "Dimension", "Blocks publication", "Status"]
    assert [m.value for m in page.metric] == ["High", "Validity", "Yes", "Open"]
    assert [t.value for t in page.text][:2] == ["What is wrong: '=latitude 62.1 is outside Bahrain",   # never run
                                               "What to do: Check the coordinates against the site survey."]
    assert page.warning[0].value == "This ID appears 2 times in the upload; the first is shown."
    assert [s.value for s in page.subheader] == ["The record", "Other issues on this record",
                                                 "Corrections for this record"]
    record = page.dataframe[0].value
    assert list(record.columns) == ["field", "as_uploaded", "trusted_now", "note"]
    assert record.iloc[0].tolist() == ["latitude", "62.10", "26.21", "this issue, changed"]
    assert not page.error                                                            # the seal is verified


def test_a_trusted_record_that_fails_its_seal_is_said_plainly_and_a_new_one_has_nothing_to_compare():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(shown_detail, default_timeout=30)
    page.session_state["detail"] = {**DETAIL, "trusted_integrity": "mismatch"}
    page.run()
    assert "does not match its seal" in page.error[0].value
    page.session_state["detail"] = {**DETAIL, "trusted": None, "trusted_integrity": None, "copies": 1}
    page.run()
    assert not page.error and not page.warning
    assert list(page.dataframe[0].value.columns) == ["field", "as_uploaded", "note"]
    assert any(c.value.startswith("Not in the trusted data yet") for c in page.caption)


def test_each_issue_in_the_list_says_whether_its_rule_blocks_publication(client, lab):
    """DC-58: severity does not say whether a record is held back; the rule does, and the list now shows it."""
    from quality.engine import load_catalogue
    rules = {r.id: r.blocks_publication for r in load_catalogue().rules}
    url = f"/validation/issues?run_id={lab['run']['run_id']}&limit=100"
    issues = client.get(url, headers=lab["tokens"]["auditor1"]).json()["items"]
    assert issues and all(i["blocks_publication"] is rules[i["rule_id"]] for i in issues)
    assert {i["blocks_publication"] for i in issues} == {True, False}        # the demo run has both kinds
    first = issues[0]
    body = detail(client, lab, "eng1", first["issue_id"]).json()
    assert body["issue"]["blocks_publication"] is body["rule"]["blocks_publication"] is rules[first["rule_id"]]

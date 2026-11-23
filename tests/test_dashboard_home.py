"""The dashboard's Home page: the state of the lab at a glance and "Your tasks", read through the API as the signed-in
user, asking only what the role may read (frontend/dashboard: logic.home_view, views.home_page)."""
from datetime import date, datetime, timezone

import pytest
from sqlalchemy import insert

from app.schema import security_finding
from dashboard import logic
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_auth import bearer
from tests.test_corrections import NAMES, dataset, decide, issues, lab, propose  # noqa: F401
from tests.test_dashboard import DASHBOARD, permissions_of, signed_in
from tests.test_rbac import people, token_for  # noqa: F401


class Counted:
    """The signed-in Api, counting its requests (Home asks about ten at most, and none the role may not make)."""

    def __init__(self, api):
        self.api, self.me, self.paths = api, api.me, []

    def can(self, permission: str) -> bool:
        return self.api.can(permission)

    def get(self, path: str, **params):
        self.paths.append(path)
        return self.api.get(path, **params)


def home_of(db, username: str) -> tuple[dict, list]:
    api = Counted(signed_in(db, username))
    return logic.home_view(api), api.paths


def texts(view: dict) -> list:
    return [t["text"] for t in view["tasks"]]


# --------------------------------------------------------------------------- through the real API

def test_an_intern_sees_the_published_sites_and_has_nothing_to_do(client, db, people):
    view, paths = home_of(db, "intern1")
    assert view == {"sites_total": 0, "tasks": []}                         # no validation:read: no runs, no uploads
    assert paths == ["/sites"]                                             # nothing the API would refuse


def test_a_correction_by_another_engineer_is_a_task_and_ones_own_is_not(client, db, lab):
    site = issues(client, lab, "VR-10")[0]["record_id"]
    theirs = propose(client, lab, "eng2", table="sites", record_id=site, action="update", field="status",
                     proposed_value="Active")
    mine = propose(client, lab, "eng1", table="sites", record_id=site, action="update", field="site_type",
                   proposed_value="Macro")
    assert theirs.status_code == mine.status_code == 201

    view, paths = home_of(db, "eng1")
    assert view["to_approve"] == 1                                         # eng2's, never eng1's own (SoD-1)
    assert "1 correction waits for your approval." in texts(view)
    assert {"text": "1 correction waits for your approval.", "page": "workflow"} in view["tasks"]
    assert view["upload"]["batch_id"] == lab["batch_id"] and view["latest_run"]["run_id"] == lab["run"]["run_id"]
    assert sum(view["latest_run"]["by_severity"].values()) == lab["run"]["issue_count"]
    assert f"Upload {lab['batch_id']} is at step 3, Anomalies: Compare the upload with the trusted data." in texts(view)
    assert view["publication"] is None and "security_open" not in view and "blocked_today" not in view
    assert len(paths) <= 12                                       # DC-63: the requests to delete an account

    decide(client, lab, "eng1", theirs.json()["request_id"])
    view, _ = home_of(db, "eng1")
    assert view["to_approve"] == 0 and not any("approval" in t for t in texts(view))
    view, _ = home_of(db, "eng2")
    assert view["to_approve"] == 1                                         # eng1's own waits for eng2


def test_a_data_analyst_sees_their_own_pending_and_rejected_corrections(client, db, lab):
    site = issues(client, lab, "VR-10")[0]["record_id"]
    pending = propose(client, lab, "analyst1", table="sites", record_id=site, action="update", field="site_type",
                      proposed_value="Macro").json()["request_id"]
    rejected = propose(client, lab, "analyst1", table="sites", record_id=site, action="update",
                       field="last_updated", proposed_value=date.today().isoformat()).json()["request_id"]
    assert decide(client, lab, "eng1", rejected, "reject", "The survey says otherwise.").status_code == 200
    propose(client, lab, "eng2", table="sites", record_id=site, action="update", field="status",
            proposed_value="Active")                                       # not the analyst's: never counted

    view, paths = home_of(db, "analyst1")
    assert pending and (view["my_pending"], view["my_rejected"]) == (1, 1)
    assert "to_approve" not in view and not any("for your approval" in t for t in texts(view))
    assert "1 correction of yours waits for an engineer's approval." in texts(view)
    assert "1 correction of yours was rejected: read the engineer's note." in texts(view)
    assert {t["page"] for t in view["tasks"]} == {"workflow"}
    assert len(paths) <= 12                                       # DC-63: the requests to delete an account


def test_an_auditor_reviews_findings_but_never_one_about_themselves(client, db, lab):
    with db.begin() as conn:
        for n, subject in enumerate(("eng1", "auditor1")):
            conn.execute(insert(security_finding).values(
                fingerprint=f"home-test-{n}", detector_id="SB-01", detector_name="Failed sign-ins", score=60,
                subject=subject, first_event_id=1, last_event_id=1, occurred_at=datetime.now(timezone.utc),
                message="Several failed sign-ins", found_by="test"))
    view, paths = home_of(db, "auditor1")
    assert view["security_open"] == 2
    assert {"text": "1 security finding waits for your review.", "page": "security"} in view["tasks"]  # not own
    assert view["integrity"] is None and (view["blocked_today"], view["blocked_week"]) == (0, 0)
    assert view["upload"]["batch_id"] == lab["batch_id"] and view["latest_run"] is not None
    assert "to_approve" not in view and "my_pending" not in view                # reads corrections, decides none
    assert not any(t["page"] == "workflow" for t in view["tasks"])              # an auditor does no workflow step
    assert len(paths) <= 15         # DC-59 department sheets; DC-60 corrections for the activity; DC-61 site sheets


def test_every_role_sees_the_same_step_though_an_analyst_reads_only_their_own_corrections(client, db, lab):
    """17 Nov (TC-45, TC-47): with eng3's correction approved, an Analyst's Home said "4. Correct" and an Auditor's
    "5. Check again". The step is now counted from GET /corrections/counts, numbers only (DC-59)."""
    site = issues(client, lab, "VR-10")[0]["record_id"]
    request_id = propose(client, lab, "eng2", table="sites", record_id=site, action="update", field="status",
                         proposed_value="Active").json()["request_id"]
    assert decide(client, lab, "eng1", request_id).status_code == 200
    assert client.post("/anomalies/runs", json={"batch_id": lab["batch_id"]},
                       headers=lab["tokens"]["eng1"]).status_code == 201                # steps 1 to 3 done
    steps = {}
    for who in ("eng1", "eng2", "analyst1", "auditor1"):
        view, _ = home_of(db, who)
        steps[who] = next(n for n, s in enumerate(view["steps"], start=1) if s["next"])
    assert steps == dict.fromkeys(steps, 5), steps                  # 5. Check again for every role, not 4 (Analyst)
    analyst = lab["tokens"]["analyst1"]
    assert client.get(f"/corrections?batch_id={lab['batch_id']}", headers=analyst).json() == []   # still own only
    assert client.get(f"/corrections/counts?batch_id={lab['batch_id']}", headers=analyst).json() == {
        "pending": 0, "approved": 1, "rejected": 0}                                   # numbers, no request
    assert client.get("/corrections/counts", headers=analyst).status_code == 422          # an upload must be named
    intern = bearer(token_for(client, "intern1"))
    assert client.get(f"/corrections/counts?batch_id={lab['batch_id']}", headers=intern).status_code == 403


def test_the_issues_shown_are_the_newest_uploads_never_an_older_ones(client, db, lab, dataset):
    """A new upload not checked yet: Home said "High issues, run 43" of the previous upload (18 Nov, mentor)."""
    files = [("files", (f"{n}.csv", (dataset / f"{n}.csv").read_bytes(), "text/csv")) for n in NAMES]
    newer = client.post("/datasets/upload", files=files, headers=lab["tokens"]["eng1"]).json()["batch_id"]
    view, _ = home_of(db, "eng1")
    assert view["upload"]["batch_id"] == newer and view["upload"]["loaded_at"]
    assert view["latest_run"] is None                                             # run 1 is of the older upload
    month = next(g for g in logic.home_rows(view, True) if g["title"] == "Latest upload")
    shown = {label: value for label, value, *_ in month["items"]}
    assert shown["Upload"] == f"#{newer}" and shown["Next step"] == "Check" and month["notes"]["Next step"] == (
        "Step 2 of 6.")
    assert shown["Problems found"] == "Not checked yet" and "Serious problems" not in shown


def test_every_figure_says_what_it_means_and_the_department_sheets_have_a_row():
    now = datetime(2026, 11, 18, 11, 0, tzinfo=timezone.utc)                      # 14:00 in Bahrain
    sheet = {"department": "BSSCore", "checked_by": "eng3", "rows": 993, "issues": 459, "score": 98.8,
             "grade": "Good"}
    data = {"sites_total": 1988, "tasks": [], "publication": PUBLICATION,
            "upload": {"batch_id": 77, "loaded_by": "eng3", "loaded_at": "2026-11-11T08:00:00Z", "row_count": 1458},
            "steps": [{"step": s, "next": s == "Publish", "skipped": False} for s in
                      ("Upload", "Check", "Anomalies", "Correct", "Check again", "Publish")],
            "latest_run": {"run_id": 43, "kind": "corrected", "by_severity": {"High": 3, "Medium": 8, "Low": 3}},
            "sheet_checks": [{**sheet, "checked_at": "2026-11-18T10:30:00Z"},           # today, Bahrain time
                             {**sheet, "checked_at": "2026-11-17T20:59:00Z"},           # 23:59 yesterday
                             {**sheet, "checked_at": "2026-11-17T21:01:00Z"}],          # 00:01 today
            "anomaly_run": {"run_id": 64, "batch_id": 77, "anomaly_count": 6, "sites_high": 3},
            "security_open": 8, "integrity": None, "blocked_today": 0, "blocked_week": 2}
    rows = logic.home_rows(data, True, now)
    assert [g["title"] for g in rows] == ["Official site data", "Latest upload", "Department sheets",
                                          "Risk and security"]
    for group in rows:                     # a plain sentence under every number, and a "?" with its source
        labels = {label for label, *_ in group["items"]}
        assert set(group["notes"]) == labels and set(group["helps"]) == labels, group["title"]
        assert group["note"] == logic.HOME_GROUPS[next(k for k, v in logic.HOME_GROUPS.items()
                                                       if v[0] == group["title"])][1]
    shown = {label: value for g in rows for label, value, *_ in g["items"]}
    notes = {label: text for g in rows for label, text in g["notes"].items()}
    assert shown["Next step"] == "Publish" and notes["Next step"] == "Step 6 of 6."
    assert shown["Serious problems"] == "3" and notes["Serious problems"] == "Severity High, in check 43 (with corrections)."
    assert notes["Upload"] == "The month's six files, uploaded 11 Nov 2026 by eng3: 1,458 records."
    assert shown["Last updated"] == "25 Oct 2026" and notes["Last updated"].startswith("Publication 4 at 09:00: 17,312")
    assert shown["Sheets checked today"] == "2" and shown["Latest sheet's score"] == "98.8 · Good"
    assert notes["Latest sheet's score"] == "BSSCore, 2026-11-18 13:30, by eng3."
    assert shown["Files blocked this week"] == "2" and notes["Unusual changes"].startswith("In upload 77 ")
    assert shown["Official data intact"] == "Not checked yet"
    assert [g["title"] for g in logic.home_rows({"sites_total": 5, "tasks": []}, False)] == ["Official site data"]


def test_latest_activity_says_who_did_what_newest_first_and_neutralises_names():
    batches = [{"batch_id": 78, "loaded_by": "nader", "loaded_at": "2026-11-18T11:12:00Z", "row_count": 1461}]
    sheets = [{"department": "RAN Development", "checked_by": "=cmd", "checked_at": "2026-11-18T12:40:00Z",
               "score": 65.94, "grade": "Poor", "rows": 993, "issues": 5237}]
    publications = [{**PUBLICATION, "publication_id": 6, "batch_id": 78, "published_at": "2026-11-18T17:03:00Z",
                     "published_by": "eng3", "records_published": 1422,
                     "metrics": {**PUBLICATION["metrics"], "sites_added": 3, "sites_updated": 74}}]
    corrections = [{"request_id": 33, "status": "approved", "table_name": "cells", "record_id": "BH-NOR-7025-S1",
                    "field": "controller_id", "proposed_by": "eng3", "proposed_at": "2026-11-17T10:51:00Z",
                    "decided_by": "eng2", "decided_at": "2026-11-17T10:57:00Z"}]
    events = logic.activity(batches, sheets, publications, corrections)
    assert [e["when"] for e in events] == ["2026-11-18 20:03", "2026-11-18 15:40", "2026-11-18 14:12",
                                           "2026-11-17 13:57", "2026-11-17 13:51"]      # Bahrain time, newest first
    assert events[0]["what"] == "Published upload 78 into the official data: 1,422 records, 3 new sites, 34 kept out"
    assert events[1]["who"] == "'=cmd" and "RAN Development sheet: 65.9 (Poor)" in events[1]["what"]
    assert events[2] == {"when": "2026-11-18 14:12", "who": "nader",
                         "what": "Uploaded this month's files (upload 78): 1,461 records"}
    assert events[3]["what"] == "Approved correction 33 of eng3" and events[3]["who"] == "eng2"
    assert len(logic.activity(batches * 20, [], [], [])) == logic.ACTIVITY_SIZE


def test_home_says_in_plain_words_how_things_stand_and_how_far_the_upload_is():
    steps = [{"step": s, "done": s != "Publish", "skipped": False, "next": s == "Publish"} for s in
             ("Upload", "Check", "Anomalies", "Correct", "Check again", "Publish")]
    data = {"sites_total": 1988, "tasks": [{"text": "x", "page": "workflow"}],
            "publication": {**PUBLICATION, "publication_id": 5, "published_at": "2026-11-18T17:03:00Z"},
            "upload": {"batch_id": 77}, "steps": steps}
    assert logic.home_summary(data) == ("info", "The official data holds 1,988 sites, last updated 18 Nov 2026 at 20:03. "
                                                "The latest upload (77) is the month's files: at the step Publish. 1 "
                                                "thing waits for you below.")
    assert logic.step_progress(steps) == (5 / 6, "5 of 6 steps done; next, step 6: Publish")
    done = [{**s, "done": True, "next": False} for s in steps]
    assert logic.step_progress(done) == (1.0, "6 of 6 steps done: published")
    kind, text = logic.home_summary({**data, "tasks": [], "steps": done})
    assert kind == "success" and text.endswith("The latest upload (77) is the month's files: published. Nothing waits for you.")


def test_published_sites_shows_the_new_sites_of_the_latest_publication():
    later = {**PUBLICATION, "publication_id": 6, "metrics": {**PUBLICATION["metrics"], "sites_added": 3,
                                                             "sites_updated": 74}}
    rows = logic.home_rows({"sites_total": 1991, "tasks": [], "publication": later}, False)
    assert rows[0]["items"][0] == ("Sites", "1,991", "+3 new")
    assert rows[0]["notes"]["Sites"].endswith("The last update added 3 new sites and updated 74 already there.")
    nothing_new = logic.home_rows({"sites_total": 1988, "tasks": [], "publication": {**later, "metrics": {
        **later["metrics"], "sites_added": 0, "sites_updated": 77}}}, False)[0]["notes"]["Sites"]
    assert nothing_new.endswith("added no new site and updated 77 already there.")
    none_new = {**later, "metrics": {**later["metrics"], "sites_added": 0}}
    assert logic.home_rows({"sites_total": 1991, "tasks": [], "publication": none_new}, False)[0]["items"][0] == (
        "Sites", "1,991")                                                  # no arrow for nothing new
    before = logic.home_rows({"sites_total": 1988, "tasks": [], "publication": PUBLICATION}, False)[0]
    assert before["items"][0] == ("Sites", "1,988") and before["notes"]["Sites"] == (
        "Network sites checked, approved and sealed.")                    # a publication before DC-60


def test_a_publication_counts_the_sites_it_added_and_those_it_updated(client, lab, dataset):
    """Before DC-60 Home could not say whether a publication added sites: 1,988 stayed 1,988 after upload 77."""
    eng1, eng2 = lab["tokens"]["eng1"], lab["tokens"]["eng2"]
    run = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": True},
                      headers=eng1).json()
    first = client.post("/publications", json={"run_id": run["run_id"]}, headers=eng2).json()["metrics"]
    assert first["sites_added"] > 0 and first["sites_updated"] == 0               # an empty trusted data
    files = [("files", (f"{n}.csv", (dataset / f"{n}.csv").read_bytes(), "text/csv")) for n in NAMES]
    again = client.post("/datasets/upload", files=files, headers=eng1).json()["batch_id"]
    run = client.post("/validation/runs", json={"batch_id": again, "apply_corrections": True}, headers=eng1).json()
    second = client.post("/publications", json={"run_id": run["run_id"]}, headers=eng2).json()["metrics"]
    assert second["sites_added"] == 0 and second["sites_updated"] == first["sites_added"]   # the same sites again


# --------------------------------------------------------------------------- the page (Streamlit installed)

PUBLICATION = {"publication_id": 4, "batch_id": 6, "records_published": 17312, "records_held_back": 34,
               "published_at": "2026-10-25T06:00:00Z", "published_by": "eng1",
               "metrics": {"completeness_before_pct": 99.92, "completeness_after_pct": 100.0}}


class HomeApi:
    """Answers what Home asks; a pending correction by eng2 and one by the user (eng1) itself."""

    def __init__(self, role: str, publications: list | None = None):
        self.me = {"username": "eng1", "role": role, "permissions": permissions_of(role)}
        self.publications = [PUBLICATION] if publications is None else publications

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        corrections = [{"request_id": 2, "batch_id": 7, "status": "pending", "proposed_by": "eng2",
                        "table_name": "sites", "record_id": "BH-CAP-0001", "field": "status",
                        "proposed_at": "2026-10-25T07:00:00Z", "decided_at": None, "decided_by": None},
                       {"request_id": 1, "batch_id": 7, "status": "pending", "proposed_by": "eng1",
                        "table_name": "sites", "record_id": "BH-CAP-0002", "field": "status",
                        "proposed_at": "2026-10-25T06:30:00Z", "decided_at": None, "decided_by": None}]
        answers = {"/sites": {"total": 28, "items": []}, "/publications": self.publications,
                   "/datasets": [{"batch_id": 7, "source": "api-upload", "loaded_by": "eng1", "row_count": 1200}],
                   "/validation/runs": [{"run_id": 9, "batch_id": 7, "kind": "raw", "issue_count": 3,
                                         "corrections_applied": 0}],
                   "/validation/runs/9": {"run_id": 9, "by_severity": {"High": 1, "Low": 2}},
                   "/corrections": corrections, "/anomalies/runs": [], "/anomalies": {"total": 0, "items": []},
                   "/corrections/counts": {"pending": 2, "approved": 0, "rejected": 0}, "/sheets/checks": [],
                   "/site-sheets": [], "/account-deletions": []}
        assert self.can("validation:read") or path == "/sites", f"{path} would be refused"
        return answers[path]


def open_home(role: str, api=None):
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=30)
    page.session_state["api"] = api or HomeApi(role)
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Home"]       # the first page after sign-in
    return page


def test_an_engineers_home_shows_the_figures_and_links_each_task_to_its_page():
    page = open_home("RAN Engineer")
    shown = {m.label: m.value for m in page.metric}
    assert shown["Sites"] == "28" and shown["Last updated"] == "25 Oct 2026"
    assert shown["Required fields filled"] == "100.00%" and shown["Records kept out"] == "34"
    assert shown["Upload"] == "#7" and shown["Next step"] == "Anomalies"
    assert (shown["Serious problems"], shown["Moderate problems"], shown["Minor problems"]) == ("1", "0", "2")
    assert [s.value for s in page.subheader] == ["Official site data", "Latest upload", "Department sheets",
                                                 "Your tasks", "Latest activity"]   # DC-60: a panel for each group
    assert page.caption[0].value.startswith("Good ")                          # the greeting, not the two lines
    assert "Network sites checked, approved and sealed." in [c.value for c in page.caption]   # a note per figure
    assert page.success or page.info                                          # the plain summary on top
    assert page.get("progress")                                               # the upload's six steps
    links = [(e.proto.label, e.proto.page) for e in page.get("page_link")]
    assert ("1 correction waits for your approval.", "workflow") in links            # eng2's, not the user's own
    assert ("Upload 7 is at step 3, Anomalies: Compare the upload with the trusted data.", "workflow") in links
    assert not any("Nothing waits" in t.value for t in page.text)
    assert all(m.help for m in page.metric)                                       # every figure has its "?"
    assert "Refresh" in [b.label for b in page.button]
    assert not any(c.value.startswith("Read from the API at ") for c in page.caption)   # 19 Nov: not wanted
    assert shown["Sheets checked today"] == "0"                                   # no sheet checked yet
    assert "Risk and security" not in [c.value for c in page.subheader]          # no anomaly run yet: no risk row


def test_a_published_upload_has_no_next_step_and_no_step_task():
    """Upload 7 is published (publication 4) without its anomaly step: the workflow is over, the step skipped."""
    published = {**PUBLICATION, "batch_id": 7}
    page = open_home("RAN Engineer", HomeApi("RAN Engineer", [published]))
    shown = {m.label: m.value for m in page.metric}
    assert shown["Next step"] == "Done"
    assert next(m for m in page.metric if m.label == "Next step").help ==         "Skipped: not done before publication: Anomalies, Correct, Check again."   # its corrections still wait
    links = [e.proto.label for e in page.get("page_link")]
    assert links == ["1 correction waits for your approval."]                    # no step task


def test_an_auditors_home_has_the_three_rows():
    class AuditorApi(HomeApi):
        def get(self, path: str, **params):
            answers = {"/anomalies/runs": [{"run_id": 3, "batch_id": 7, "anomaly_count": 5, "sites_high": 2}],
                       "/security/findings": {"total": 0, "items": []}, "/integrity/checks": [],
                       "/audit/events": {"total": 0, "items": []}}
            return answers[path] if path in answers else super().get(path, **params)

    page = open_home("Auditor", AuditorApi("Auditor"))
    assert [c.value for c in page.subheader][:4] == ["Official site data", "Latest upload", "Department sheets",
                                                     "Risk and security"]
    shown = {m.label: m.value for m in page.metric}
    assert shown["Sites at high risk"] == "2" and shown["Official data intact"] == "Not checked yet"
    assert shown["Files blocked today"] == "0"


def test_an_interns_home_says_nothing_waits():
    page = open_home("Intern")
    assert [(m.label, m.value) for m in page.metric] == [("Sites", "28")]
    assert [c.value for c in page.subheader] == ["Official site data", "Your tasks"]   # only what the role may read
    assert not page.get("page_link") and any(t.value == "Nothing waits for you." for t in page.text)

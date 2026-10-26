"""The dashboard's Home page: the state of the lab at a glance and "Your tasks", read through the API as the signed-in
user, asking only what the role may read (frontend/dashboard: logic.home_view, views.home_page)."""
from datetime import date, datetime, timezone

import pytest
from sqlalchemy import insert

from app.schema import security_finding
from dashboard import logic
from tests.test_auth import client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, decide, issues, lab, propose  # noqa: F401
from tests.test_dashboard import DASHBOARD, permissions_of, signed_in
from tests.test_rbac import people  # noqa: F401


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
    assert len(paths) <= 10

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
    assert len(paths) <= 10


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
    assert len(paths) <= 12


# --------------------------------------------------------------------------- the page (Streamlit installed)

PUBLICATION = {"publication_id": 4, "batch_id": 6, "records_published": 17312, "records_held_back": 34,
               "published_at": "2026-10-25T06:00:00Z",
               "metrics": {"completeness_before_pct": 99.92, "completeness_after_pct": 100.0}}


class HomeApi:
    """Answers what Home asks; a pending correction by eng2 and one by the user (eng1) itself."""

    def __init__(self, role: str, publications: list | None = None):
        self.me = {"username": "eng1", "role": role, "permissions": permissions_of(role)}
        self.publications = [PUBLICATION] if publications is None else publications

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        corrections = [{"request_id": 2, "batch_id": 7, "status": "pending", "proposed_by": "eng2"},
                       {"request_id": 1, "batch_id": 7, "status": "pending", "proposed_by": "eng1"}]
        answers = {"/sites": {"total": 28, "items": []}, "/publications": self.publications,
                   "/datasets": [{"batch_id": 7, "source": "api-upload", "loaded_by": "eng1", "row_count": 1200}],
                   "/validation/runs": [{"run_id": 9, "batch_id": 7, "kind": "raw", "issue_count": 3,
                                         "corrections_applied": 0}],
                   "/validation/runs/9": {"run_id": 9, "by_severity": {"High": 1, "Low": 2}},
                   "/corrections": corrections, "/anomalies/runs": [], "/anomalies": {"total": 0, "items": []}}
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
    assert shown["Published sites"] == "28" and shown["Latest publication"] == "#4"
    assert shown["Completeness after cleaning"] == "100.00%" and shown["Records held back"] == "34"
    assert shown["Newest upload"] == "#7" and shown["Its next step"] == "3. Anomalies"
    assert (shown["High issues, run 9"], shown["Medium issues, run 9"], shown["Low issues, run 9"]) == ("1", "0", "2")
    assert [s.value for s in page.subheader] == ["Your tasks"]
    links = [(e.proto.label, e.proto.page) for e in page.get("page_link")]
    assert ("1 correction waits for your approval.", "workflow") in links            # eng2's, not the user's own
    assert ("Upload 7 is at step 3, Anomalies: Compare the upload with the trusted data.", "workflow") in links
    assert not any("Nothing waits" in t.value for t in page.text)
    captions = [c.value for c in page.caption]
    assert [c for c in captions if c in ("Trusted data", "This month", "Risk and security")] == [
        "Trusted data", "This month"]                                          # no anomaly run yet: no risk row


def test_a_published_upload_has_no_next_step_and_no_step_task():
    """Upload 7 is published (publication 4) without its anomaly step: the workflow is over, the step skipped."""
    published = {**PUBLICATION, "batch_id": 7}
    page = open_home("RAN Engineer", HomeApi("RAN Engineer", [published]))
    shown = {m.label: m.value for m in page.metric}
    assert shown["Its next step"] == "Published"
    assert next(m for m in page.metric if m.label == "Its next step").help ==         "Skipped: not done before publication: Anomalies, Correct, Check again."   # its corrections still wait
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
    assert [c.value for c in page.caption if c.value in ("Trusted data", "This month", "Risk and security")] == [
        "Trusted data", "This month", "Risk and security"]
    shown = {m.label: m.value for m in page.metric}
    assert shown["Sites at high risk"] == "2" and shown["Latest integrity check"] == "None yet"
    assert shown["Files blocked today"] == "0"


def test_an_interns_home_says_nothing_waits():
    page = open_home("Intern")
    assert [(m.label, m.value) for m in page.metric] == [("Published sites", "28")]
    assert [c.value for c in page.caption if c.value in ("Trusted data", "This month", "Risk and security")] == [
        "Trusted data"]                                                        # only the rows the role can see
    assert not page.get("page_link") and any(t.value == "Nothing waits for you." for t in page.text)

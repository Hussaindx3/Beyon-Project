"""The dashboard's "Monthly data" page: the month's upload, its checks, corrections and publication, done through
the API as the signed-in user (frontend/dashboard: logic.workflow_view, views.workflow_page)."""
import pytest

from dashboard import logic
from dashboard.client import NotAllowed
from tests.test_auth import PASSWORD, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import NAMES, dataset  # noqa: F401
from tests.test_dashboard import ROOT, permissions_of, signed_in
from tests.test_rbac import people  # noqa: F401
from app.schema import RAN_COLUMNS
from app.users import create_user


# --------------------------------------------------------------------------- without the API

def test_any_file_can_be_chosen_and_the_page_says_what_it_will_do_with_it():
    assert logic.upload_plan([]) == {"mode": "none", "problem": None, "refused": [], "note": None}
    month = ["Controllers Oct.csv", "sites_oct.CSV", "sectors.csv", "my cells.csv", "equipment (2).csv", "tx.csv"]
    assert logic.upload_plan(month) == {"mode": "month", "problem": None, "refused": [], "note": None}   # the API
    assert logic.upload_plan(["Bahrain_Site_Database.xlsx"])["mode"] == "check"           # finds each table
    assert logic.upload_plan(["anomalies_run38_2026-10-12.csv"])["mode"] == "check"       # one file: checked only
    plan = logic.upload_plan(["report.pdf", "macro.xlsm", "old.XLS", "no extension", "sites.csv"])
    assert plan["mode"] == "problem" and [n for n, _ in plan["refused"]] == ["report.pdf", "macro.xlsm", "old.XLS",
                                                                                 "no extension"]
    assert plan["refused"][0][1] == logic.NOT_A_SHEET and "macros are never accepted" in plan["refused"][1][1]
    assert "old Excel format" in plan["refused"][2][1] and plan["problem"].startswith("Only Excel (.xlsx) and CSV")
    for name in ("report.pdf", "Slides.PPTX", "letter.docx", "notes.txt", "tool.exe", "no extension"):   # DC-51
        assert logic.upload_plan([name]) == {"mode": "scan", "problem": None, "refused": [], "note": None}
    assert "macros are never accepted" in logic.upload_plan(["macro.xlsm"])["note"]     # checked for safety instead
    assert logic.upload_plan(["a.csv", "a.csv"])["problem"] == "The same file was chosen twice."
    assert "An Excel file is checked on its own" in logic.upload_plan(month[:5] + ["book.xlsx"])["problem"]
    assert logic.upload_plan(month[:2])["problem"].startswith("2 files chosen. Choose one file to check it")
    assert [logic.file_type(n) for n in ["a.b.CSV", ".csv", "C:\\x\\y.XlSx", "z"]] == [".csv", "", ".xlsx", ""]
    assert logic.MONTH_TABLES == tuple(RAN_COLUMNS) and set(logic.MONTH_TABLES) == set(NAMES)   # the API's tables


def run(run_id, kind="raw", issues=10, applied=0):
    return {"run_id": run_id, "batch_id": 7, "kind": kind, "issue_count": issues, "corrections_applied": applied,
            "as_of": "2026-10-25"}


def test_the_steps_say_what_is_done_and_what_comes_next():
    def state(runs=(), corrections=(), anomalies=(), publications=()):
        steps = logic.workflow_steps(list(runs), list(corrections), list(anomalies), list(publications))
        return [("next" if s["next"] else "done" if s["done"] else "skipped" if s["skipped"] else "-") for s in steps]

    assert state() == ["done", "next", "-", "-", "-", "-"]
    assert state([run(1)]) == ["done", "done", "next", "-", "-", "-"]
    anomalies = [{"run_id": 3, "anomaly_count": 4}]
    pending, approved = {"status": "pending"}, {"status": "approved"}
    assert state([run(1)], [pending], anomalies) == ["done", "done", "done", "next", "-", "-"]
    assert state([run(1)], [approved], anomalies) == ["done", "done", "done", "done", "next", "-"]
    assert state([run(2, "corrected", 2, applied=1), run(1)], [approved], anomalies) == \
        ["done", "done", "done", "done", "done", "next"]
    # a correction approved after the corrected run: that run is out of date, as the API would say
    assert state([run(2, "corrected", 2, applied=1), run(1)], [approved, approved], anomalies)[4] == "next"
    published = {"publication_id": 5, "records_published": 900}
    assert state([run(2, "corrected", applied=1), run(1)], [approved], anomalies, [published]) == ["done"] * 6


def test_once_published_no_step_is_next_and_a_step_left_out_is_skipped_in_words():
    published = {"publication_id": 4, "records_published": 900}
    steps = logic.workflow_steps([run(2, "corrected", applied=1), run(1)], [{"status": "approved"}], [], [published])
    assert not any(s["next"] for s in steps)                                     # the workflow is over
    assert [logic.step_state(s) for s in steps] == ["Done", "Done", "Skipped", "Done", "Done", "Done"]
    assert steps[2]["detail"] == "Skipped: not done before publication"
    unpublished = logic.workflow_steps([run(1)], [], [], [])
    assert [logic.step_state(s) for s in unpublished] == ["Done", "Done", "Next", "To do", "To do", "To do"]


def test_a_correction_is_asked_of_the_api_as_typed_and_only_others_may_decide():
    issue = {"issue_id": 31, "table_name": "sites", "record_id": "BH-CAP-0001", "field": "latitude"}
    body = logic.correction_body(7, issue, "sites", " BH-CAP-0001 ", "update", "latitude", " 26.2 ",
                                 " Site survey ", " Measured again on site. ")
    assert body == {"batch_id": 7, "table": "sites", "record_id": "BH-CAP-0001", "action": "update",
                    "field": "latitude", "proposed_value": "26.2", "source_reference": "Site survey",
                    "justification": "Measured again on site.", "issue_id": 31}
    excluded = logic.correction_body(7, None, "cells", "C1", "exclude", "band", "x", "Survey", "Not on air any more.")
    assert "field" not in excluded and "proposed_value" not in excluded and "issue_id" not in excluded
    assert logic.correction_body(7, None, "sites", "S1", "rename", "", "BH-CAP-0002", "Plan", "New naming plan.")[
        "proposed_value"] == "BH-CAP-0002"
    assert logic.issue_fields({"field": "latitude,longitude"}) == ["latitude", "longitude"]
    assert logic.issue_fields({"field": ""}) == [] and logic.issue_fields({"field": "band"}) == ["band"]
    assert logic.may_decide({"status": "pending", "proposed_by": "eng1"}, "eng2")
    assert not logic.may_decide({"status": "pending", "proposed_by": "eng1"}, "eng1")
    assert not logic.may_decide({"status": "approved", "proposed_by": "eng1"}, "eng2")


# --------------------------------------------------------------------------- through the real API

def test_a_month_goes_from_upload_to_publication_through_the_api_as_each_user(client, db, people, dataset):
    with db.connect() as conn:
        create_user(conn, "eng2", "RAN Engineer", PASSWORD)
    eng1, eng2, auditor = signed_in(db, "eng1"), signed_in(db, "eng2"), signed_in(db, "auditor1")
    files = [(f"{name}.csv", (dataset / f"{name}.csv").read_bytes()) for name in NAMES]
    with pytest.raises(NotAllowed):
        auditor.post_files("/datasets/upload", files)                             # the API decides, not the page
    batch = eng1.post_files("/datasets/upload", files)
    batch_id = batch["batch_id"]
    assert logic.batch_label(batch).startswith(f"Upload {batch_id}: ")

    raw = eng1.post("/validation/runs", {"batch_id": batch_id, "apply_corrections": False})
    view = logic.workflow_view(eng1, batch_id)
    assert [r["run_id"] for r in view["raw_runs"]] == [raw["run_id"]] and view["steps"][1]["done"]
    issues = logic.all_pages(eng1, "/validation/issues", maximum=logic.ISSUES_SHOWN, run_id=raw["run_id"])
    issue = next(i for i in issues if i["rule_id"] == "VR-10")
    body = logic.correction_body(batch_id, issue, "sites", issue["record_id"], "update", "last_updated",
                                 "2026-10-25", "Site survey 2026-10", "Date checked against the site survey.")
    proposed = eng1.post("/corrections", body)
    view = logic.workflow_view(eng2, batch_id)
    [shown] = [c for c in view["corrections"] if c["request_id"] == proposed["request_id"]]
    assert logic.may_decide(shown, "eng2") and not logic.may_decide(shown, "eng1")
    with pytest.raises(NotAllowed):
        eng1.post(f"/corrections/{proposed['request_id']}/approve", {"note": ""})   # never one's own (SoD-1)
    eng2.post(f"/corrections/{proposed['request_id']}/approve", {"note": "Checked the survey."})

    corrected = eng1.post("/validation/runs", {"batch_id": batch_id, "apply_corrections": True})
    assert logic.workflow_view(eng1, batch_id)["steps"][4]["done"]                # check again: up to date
    with pytest.raises(NotAllowed):
        auditor.post("/publications", {"run_id": corrected["run_id"]})              # only engineers publish
    published = eng1.post("/publications", {"run_id": corrected["run_id"]})
    view = logic.workflow_view(auditor, batch_id)                                # an auditor reads it all
    assert view["publications"][0]["publication_id"] == published["publication_id"]
    assert view["steps"][5]["done"] and view["corrections"][0]["status"] == "approved"


# --------------------------------------------------------------------------- the page (Streamlit installed)

ISSUE = {"issue_id": 31, "rule_id": "VR-02", "rule_name": "Coordinates inside Bahrain", "severity": "High",
         "dimension": "Validity", "table_name": "sites", "record_id": "BH-CAP-0001", "field": "latitude",
         "message": "=latitude 62.1 is outside Bahrain", "action": "Correct the position.", "related_id": "",
         "status": "Open", "blocks_publication": True}


class MonthApi:
    """One upload with a raw run and one issue; records what the page asks the API to do."""

    def __init__(self, role: str):
        self.me = {"username": "eng1", "role": role, "permissions": permissions_of(role)}
        self.posts = []

    def can(self, permission: str) -> bool:
        return permission in self.me["permissions"]

    def get(self, path: str, **params):
        answers = {"/datasets": [{"batch_id": 7, "source": "api-upload", "loaded_by": "eng1", "row_count": 1200,
                                  "rows": {}}],
                   "/validation/runs": [run(9)], "/corrections": [], "/anomalies/runs": [], "/publications": [],
                   "/corrections/counts": {"pending": 0, "approved": 0, "rejected": 0},
                   "/validation/runs/9": {**run(9), "issues": 1, "by_severity": {"High": 1}},
                   "/validation/issues": {"total": 1, "items": [ISSUE]}}
        return answers[path]

    def post(self, path: str, body=None, timeout=None):
        self.posts.append((path, body))
        return {"run_id": 10, "issue_count": 0}


def month_page():
    from dashboard import views
    views.workflow_page()


@pytest.mark.parametrize("role, actions", [
    ("RAN Engineer", ["Quick check", "Deep check", "Check the upload", "Check again with the approved corrections",
                      "Look for anomalies"]),
    ("Auditor", []),                                                     # reads every step, changes nothing
])
def test_the_page_shows_the_steps_and_offers_only_what_the_role_may_do(role, actions):
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(month_page, default_timeout=30)
    page.session_state["api"] = MonthApi(role)
    page.run()
    assert not page.exception and [t.value for t in page.title] == ["Monthly data"]
    assert [m.label for m in page.metric][:6] == ["1. Upload", "2. Check", "3. Anomalies", "4. Correct",
                                                  "5. Check again", "6. Publish"]
    assert [m.value for m in page.metric][:3] == ["Done", "Done", "Next"]
    assert sorted(b.label for b in page.button) == sorted(actions)
    issues = page.dataframe[0].value
    assert issues["message"][0] == "'" + ISSUE["message"]                        # formula text shown, never run
    assert issues["blocks_publication"][0] == "Yes"                              # DC-58: the rule says, not severity
    assert logic.BLOCKING_NOTE in [c.value for c in page.caption]


class PublishedMonthApi(MonthApi):
    """The same upload, published without its anomaly step."""

    def get(self, path: str, **params):
        if path == "/validation/runs":
            return [run(10, "corrected", 0), run(9)]
        if path == "/publications":
            return [{"publication_id": 4, "batch_id": 7, "records_published": 1100, "records_held_back": 0,
                     "metrics": {"completeness_before_pct": 99.0, "completeness_after_pct": 100.0,
                                 "duplicate_sites_before": 0, "duplicate_sites_after": 0,
                                 "issues_before": 10, "issues_after_corrections": 0}}]
        if path == "/validation/runs/10":
            return {**run(10, "corrected", 0), "by_severity": {}}
        if path == "/publications/4/held-back":
            return {"total": 0, "items": []}
        return super().get(path, **params)


def test_a_published_upload_shows_the_step_left_out_as_skipped_and_nothing_next():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(month_page, default_timeout=30)
    page.session_state["api"] = PublishedMonthApi("Auditor")
    page.run()
    assert not page.exception
    assert [m.value for m in page.metric][:6] == ["Done", "Done", "Skipped", "Skipped", "Done", "Done"]  # no correction
    assert page.metric[2].help == "Skipped: not done before publication"
    assert not any(i.value.startswith("Next:") for i in page.info)


class ChosenFile:
    """What st.file_uploader hands the page: the name the user's file has, its bytes and an id."""

    def __init__(self, name: str, data: bytes = b"x"):
        self.name, self.data, self.file_id = name, data, f"id-{name}"

    def getvalue(self) -> bytes:
        return self.data


class UploadApi(MonthApi):
    def post_file(self, path: str, filename: str, data: bytes, **params):
        self.posts.append((path, filename))
        self.params = params
        from tests.test_dashboard import SHEET_RESULT
        from tests.test_dashboard_files import BLOCKED
        return BLOCKED if path == "/files/scan" else SHEET_RESULT

    def post_files(self, path: str, files: list):
        self.posts.append((path, [name for name, _ in files]))
        return {"batch_id": 70, "row_count": 1200}


def chosen():
    import streamlit as st
    from dashboard import views
    views.upload_actions(st.session_state["chosen"])


def chosen_page(role: str, names: list):
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(chosen, default_timeout=30)
    fake = UploadApi(role)
    page.session_state["api"], page.session_state["chosen"] = fake, [ChosenFile(n) for n in names]
    page.run()
    assert not page.exception
    return page, fake


def test_one_file_on_its_own_is_checked_by_the_api_and_kept_nowhere():
    page, fake = chosen_page("RAN Engineer", ["Bahrain_Site_Database.xlsx"])
    assert [b.label for b in page.button] == ["Check this file"] and not fake.posts     # nothing sent before a click
    assert page.button[0].disabled                                                      # its department first (DC-55)
    page.selectbox(key="month-department").set_value("RNP").run()
    assert not page.button[0].disabled
    page.button[0].click().run()
    assert not page.exception and fake.posts == [("/sheets/check", "Bahrain_Site_Database.xlsx")]
    assert fake.params == {"department": "RNP"}                                         # the code, never a name typed
    assert any(c.value.startswith("Checked only: this file was not stored") for c in page.caption)
    assert page.metric[0].label == "Problems" and page.metric[0].value == "1,003"        # the API's answer, shown
    page.session_state["chosen"] = []                                                   # the file is removed
    page.run()
    assert "month-check" not in page.session_state and not page.metric                  # and its result goes


def test_six_csv_files_under_any_names_are_sent_together_as_the_month():
    names = ["Controllers Oct.csv", "sites_oct.CSV", "sectors.csv", "my cells.csv", "equipment (2).csv", "tx.csv"]
    page, fake = chosen_page("RAN Engineer", names)
    assert [b.label for b in page.button] == ["Upload as the month's data"]
    page.button[0].click().run()
    assert fake.posts == [("/datasets/upload", names)]                                  # the API finds each table
    assert page.session_state["workflow-notice"] == ("success", "Upload 70 stored: 1,200 records. Check it next.")
    assert page.session_state["month-files-round"] == 1                    # an empty picker: not sent twice


def test_any_other_file_on_its_own_is_checked_for_safety_and_its_name_never_sent():
    page, fake = chosen_page("Data Analyst", ["Ahmed contract (signed).PDF"])
    assert [b.label for b in page.button] == ["Check this file for safety"] and not fake.posts
    page.button[0].click().run()
    assert not page.exception and fake.posts == [("/files/scan", "upload.pdf")]          # the extension only
    assert page.error[0].value.startswith("BLOCKED: Do not open this file.")
    assert [m.label for m in page.metric][:2] == ["Verdict", "Points found"]
    page.session_state["chosen"] = []                                                   # the file is removed
    page.run()
    assert "month-check" not in page.session_state and not page.error                   # and its result goes
    page, fake = chosen_page("RAN Engineer", ["macro.xlsm"])
    assert "macros are never accepted" in page.info[0].value and page.button[0].label == "Check this file for safety"


def test_files_that_cannot_go_together_are_refused_before_anything_is_sent():
    page, fake = chosen_page("Data Analyst", ["=cmd|' /C calc'!A0.pdf", "macro.xlsm", "sites.csv"])
    assert not page.button and not fake.posts
    assert page.warning[0].value.startswith("Only Excel (.xlsx) and CSV files go together. Choose any other file")
    refused = page.dataframe[0].value
    assert refused["file"].tolist() == ["'=cmd|' /C calc'!A0.pdf", "macro.xlsm"]        # a name is only text
    assert "macros are never accepted" in refused["refused_because"][1]


def test_starting_a_check_asks_the_api_and_says_what_it_found():
    testing = pytest.importorskip("streamlit.testing.v1")
    page = testing.AppTest.from_function(month_page, default_timeout=30)
    fake = MonthApi("RAN Engineer")
    page.session_state["api"] = fake
    page.run()
    page.button(key="run-raw").click().run()
    assert not page.exception
    assert fake.posts == [("/validation/runs", {"batch_id": 7, "apply_corrections": False})]
    assert any("Run 10: 0 issues found." in s.value for s in page.success)


def test_severity_help_no_longer_says_high_means_blocking_and_blocking_reads_as_text():
    """DC-58: VR-08 (Low) blocks publication and VR-09 (Medium) does not, so severity help must not say "blocking"."""
    import yaml
    rules = yaml.safe_load((ROOT / "backend" / "quality" / "rule_catalogue.yaml").read_text())["rules"]
    blocking_levels = {r["severity"] for r in rules if r["blocks_publication"]}
    assert blocking_levels == {"High", "Medium", "Low"}                       # every severity has a blocking rule
    assert set(logic.SEVERITY_HELP) == set(logic.LEVELS)
    assert not any("block" in text.lower() for text in logic.SEVERITY_HELP.values())
    shown = logic.with_blocking([{"blocks_publication": True}, {"blocks_publication": False},
                                 {"blocks_publication": None}, {}])
    assert [i["blocks_publication"] for i in shown] == ["Yes", "No", "Unknown", "Unknown"]

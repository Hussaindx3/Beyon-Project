"""Two ways to check an upload (DC-39): a quick check (POST /validation/quick-check: only the rules that block
publication, nothing stored, the quality gate's answer) and a deep check (every rule, anomalies, the score)."""
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.schema import validation_run
from dashboard import logic
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, decide, issues, lab, propose  # noqa: F401
from tests.test_publication import corrected_run, publish
from tests.test_rbac import people, token_for  # noqa: F401


def quick(client, lab, who="eng1"):
    return client.post("/validation/quick-check", json={"batch_id": lab["batch_id"]}, headers=lab["tokens"][who])


def runs_stored(db) -> int:
    with db.connect() as conn:
        return conn.execute(select(func.count()).select_from(validation_run)).scalar_one()


# --------------------------------------------------------------------------- through the API

def test_the_quick_check_says_exactly_what_publishing_would_hold_back_and_stores_nothing(client, lab, db, caplog):
    caplog.set_level("INFO", logger="ran_security")
    before = runs_stored(db)
    response = quick(client, lab)
    assert response.status_code == 200, response.text
    answer = response.json()
    assert runs_stored(db) == before                                         # nothing stored
    assert answer["rules"] and all(rule.startswith("VR-") for rule in answer["rules"])
    assert answer["blocking_issues"] == sum(answer["by_rule"].values()) > 0
    assert set(answer["by_rule"]) <= set(answer["rules"])                    # only the blocking rules ran
    assert answer["would_hold_back"] == sum(t["would_hold_back"] for t in answer["tables"]) > 0
    assert any("quick_check" in r.getMessage() for r in caplog.records)      # logged, who and the counts
    published = publish(client, lab, corrected_run(client, lab)["run_id"]).json()
    assert (published["records_published"], published["records_held_back"]) == \
        (answer["would_publish"], answer["would_hold_back"])                 # the same gate, the same answer


def test_the_quick_check_applies_the_approved_corrections(client, lab):
    issue = issues(client, lab, "VR-01")[0]
    field = issue["field"].split(",")[0]
    value = {"latitude": "26.2", "longitude": "50.55"}.get(field, "Filled from the survey")
    proposed = propose(client, lab, "eng1", table=issue["table_name"], record_id=issue["record_id"],
                       action="update", field=field, proposed_value=value, issue_id=issue["issue_id"])
    assert proposed.status_code == 201, proposed.text
    first = quick(client, lab).json()
    assert first["corrections_applied"] == 0                                 # pending: not applied
    assert decide(client, lab, "eng2", proposed.json()["request_id"]).status_code == 200
    assert quick(client, lab).json()["corrections_applied"] == 1


@pytest.mark.parametrize("who", ["auditor1"])
def test_only_roles_that_run_checks_may_ask_for_a_quick_one(client, lab, people, who):
    assert quick(client, lab, who).status_code == 403
    assert client.post("/validation/quick-check", json={"batch_id": lab["batch_id"]},
                       headers=bearer(token_for(client, "intern1"))).status_code == 403
    missing = client.post("/validation/quick-check", json={"batch_id": 999_999}, headers=lab["tokens"]["eng1"])
    assert missing.status_code == 404
    extra = client.post("/validation/quick-check", json={"batch_id": lab["batch_id"], "store": True},
                        headers=lab["tokens"]["eng1"])
    assert extra.status_code == 422                                          # nothing else is accepted


def test_a_deep_check_runs_every_rule_then_anomalies_then_scores_through_the_api(client, db, people, lab):
    from tests.test_dashboard import signed_in
    from dashboard.client import NotAllowed
    said = []
    summary = logic.deep_check(signed_in(db, "eng1"), lab["batch_id"], step=said.append)
    assert summary["run"]["kind"] == "raw" and summary["run"]["issue_count"] == lab["run"]["issue_count"]
    assert summary["anomalies"]["batch_id"] == lab["batch_id"]
    assert summary["quality"]["run_id"] == summary["run"]["run_id"] and summary["quality"]["grade"]
    assert said[0] == "Checking every rule, with the approved corrections when there are any…"
    assert "(as uploaded: no approved correction)" in said[1] and said[-1].startswith("Score ")
    with pytest.raises(NotAllowed):
        logic.deep_check(signed_in(db, "auditor1"), lab["batch_id"])                    # the API decides


def test_a_deep_check_applies_the_approved_corrections_whoever_runs_it(client, db, people, lab):
    """29 Oct, the rehearsal before the UAT (F-32): an Analyst's deep check of upload 68 gave 15 issues where an
    Engineer's gave 14. The page decided from its list of corrections, and an Analyst's list holds only their own,
    so it ran without the one approved correction. Now the API decides ("if_any"), the same for every role."""
    from tests.test_dashboard import signed_in
    analyst = signed_in(db, "analyst1")
    assert logic.deep_check(analyst, lab["batch_id"])["run"]["kind"] == "raw"          # none approved yet
    coordinates = issues(client, lab, "VR-02")[0]                                    # a position outside Bahrain
    proposed = propose(client, lab, "eng1", table="sites", record_id=coordinates["record_id"], action="update",
                       field="latitude", proposed_value="26.200000", issue_id=coordinates["issue_id"])
    assert decide(client, lab, "eng2", proposed.json()["request_id"]).status_code == 200
    assert analyst.get("/corrections", batch_id=lab["batch_id"], limit=100) == []    # not the Analyst's own
    said = []
    by_analyst = logic.deep_check(analyst, lab["batch_id"], step=said.append)["run"]
    by_engineer = logic.deep_check(signed_in(db, "eng1"), lab["batch_id"])["run"]
    for run in (by_analyst, by_engineer):
        assert (run["kind"], run["corrections_applied"]) == ("corrected", 1)
    assert by_analyst["issue_count"] == by_engineer["issue_count"] < lab["run"]["issue_count"]
    assert "(with 1 approved correction)" in said[1]


def test_a_run_asks_for_the_corrections_in_one_of_three_ways_only(client, lab):
    for wrong in ("yes please", "IF_ANY", 2, None):
        response = client.post("/validation/runs", json={"batch_id": lab["batch_id"], "apply_corrections": wrong},
                               headers=lab["tokens"]["eng1"])
        assert response.status_code == 422, wrong


# --------------------------------------------------------------------------- on the page

QUICK = {"batch_id": 7, "corrections_applied": 1, "rules": ["VR-01", "VR-02", "VR-04"], "blocking_issues": 5,
         "by_rule": {"VR-01": 3, "VR-02": 2}, "would_publish": 1190, "would_hold_back": 10, "seconds": 1.42,
         "tables": [{"table": "sites", "would_publish": 990, "would_hold_back": 4}],
         "reasons": {"VR-01": 3, "parent:sites": 6, "duplicate-id": 1}}


def test_hold_reasons_are_said_in_words_most_frequent_first():
    assert logic.hold_reasons(QUICK) == [
        {"reason": "Its site is held back or not in the trusted data", "records": 6},
        {"reason": "Rule VR-01 (it blocks publication)", "records": 3},
        {"reason": "The same ID appears more than once in the upload", "records": 1}]


def month_page():
    from dashboard import views
    views.workflow_page()


def test_the_quick_check_answer_is_shown_for_its_upload_only():
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard_workflow import MonthApi

    class QuickApi(MonthApi):
        def post(self, path, body=None, timeout=None):
            self.posts.append((path, body))
            return QUICK if path == "/validation/quick-check" else super().post(path, body, timeout)

    page = testing.AppTest.from_function(month_page, default_timeout=30)
    fake = QuickApi("RAN Engineer")
    page.session_state["api"] = fake
    page.run()
    page.button(key="quick-7").click().run()
    assert not page.exception and fake.posts == [("/validation/quick-check", {"batch_id": 7})]
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Would be published"], shown["Would be held back"], shown["Blocking issues"]) == \
        ("1,190", "10", "5")
    assert any(c.value.startswith("Done in 1.4 s. Nothing was stored.") for c in page.caption)
    assert logic.REASONS_NOTE in [c.value for c in page.caption]     # 10 records, reasons adding up to 10 (DC-59)
    page.session_state["quick-check"] = (8, QUICK)                          # an answer about another upload
    page.run()
    assert "Would be published" not in {m.label for m in page.metric}


def test_after_a_deep_check_the_run_list_is_set_to_the_new_run():
    """29 Oct (F-31): the page removed the run list's choice so that it would open on the new run. The page did use
    the new run, but the browser kept showing the old run's name, and sent it back at the next click: an engineer
    selected an issue of the new run and was shown one of the old. Setting the choice updates the browser too
    (seen in Chromium with Streamlit 1.66). AppTest has no browser, so the source is checked as well."""
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard_workflow import MonthApi, run

    class DeepApi(MonthApi):
        def __init__(self, role):
            super().__init__(role)
            self.runs = [run(9)]

        def get(self, path, **params):
            answers = {"/validation/runs": self.runs,
                       "/validation/runs/10": {**run(10, "corrected", 4, 1), "by_severity": {"Low": 4}},
                       "/validation/runs/10/quality": {"run_id": 10, "score": 99.9, "grade": "Fair", "high": 0}}
            if path == "/validation/issues" and params.get("run_id") == 10:
                return {"total": 0, "items": []}
            return answers[path] if path in answers else super().get(path, **params)

        def post(self, path, body=None, timeout=None):
            self.posts.append((path, body))
            if path == "/validation/runs":
                self.runs = [run(10, "corrected", 4, 1), *self.runs]
                return self.runs[0]
            return {"run_id": 44, "batch_id": 7, "anomaly_count": 0, "sites_high": 0}

    page = testing.AppTest.from_function(month_page, default_timeout=30)
    fake = page.session_state["api"] = DeepApi("Data Analyst")
    page.run()
    assert page.selectbox(key="run-of-7").value == 9
    page.button(key="deep-7").click().run()
    assert not page.exception
    assert fake.posts[0] == ("/validation/runs", {"batch_id": 7, "apply_corrections": "if_any"})
    assert page.session_state["run-of-7"] == 10 and page.selectbox(key="run-of-7").value == 10
    page.run()                                                                # the next click
    assert page.selectbox(key="run-of-7").value == 10
    code = (Path(__file__).resolve().parent.parent / "frontend" / "dashboard" / "views.py").read_text(encoding="utf-8")
    assert 'st.session_state.pop(f"run-of-' not in code


def test_an_auditor_reads_the_upload_but_is_offered_no_check():
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard_workflow import MonthApi
    page = testing.AppTest.from_function(month_page, default_timeout=30)
    page.session_state["api"] = MonthApi("Auditor")
    page.run()
    assert not page.exception and not page.button and not page.expander       # no upload, no single steps either

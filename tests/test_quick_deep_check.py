"""Two ways to check an upload (DC-39): a quick check (POST /validation/quick-check: only the rules that block
publication, nothing stored, the quality gate's answer) and a deep check (every rule, anomalies, the score)."""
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
    summary = logic.deep_check(signed_in(db, "eng1"), lab["batch_id"], corrected=False, step=said.append)
    assert summary["run"]["kind"] == "raw" and summary["run"]["issue_count"] == lab["run"]["issue_count"]
    assert summary["anomalies"]["batch_id"] == lab["batch_id"]
    assert summary["quality"]["run_id"] == summary["run"]["run_id"] and summary["quality"]["grade"]
    assert said[0] == "Checking every rule…" and said[-1].startswith("Score ")
    with pytest.raises(NotAllowed):
        logic.deep_check(signed_in(db, "auditor1"), lab["batch_id"], corrected=False)   # the API decides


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
    page.session_state["quick-check"] = (8, QUICK)                          # an answer about another upload
    page.run()
    assert "Would be published" not in {m.label for m in page.metric}


def test_an_auditor_reads_the_upload_but_is_offered_no_check():
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard_workflow import MonthApi
    page = testing.AppTest.from_function(month_page, default_timeout=30)
    page.session_state["api"] = MonthApi("Auditor")
    page.run()
    assert not page.exception and not page.button and not page.expander       # no upload, no single steps either

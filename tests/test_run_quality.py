"""How clean a checked upload is (quality/score.py; GET /validation/runs/{id}/quality; DC-37): a score out of 100
from the quality dimensions, clean records by table, clean sites by region, and the score over time."""
import pytest

from dashboard import logic
from quality import score
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_corrections import dataset, decide, issues, lab, propose  # noqa: F401
from tests.test_publication import corrected_run
from tests.test_rbac import people, token_for  # noqa: F401


# --------------------------------------------------------------------------- the score itself

def test_a_part_is_the_share_of_records_with_no_issue_of_that_dimension():
    found = [("sites", "S1", "Completeness", "Medium"), ("sites", "S1", "Completeness", "Low"),   # one record
             ("cells", "C1", "Validity", "Medium")]
    result = score.run_score(200, found)
    parts = {p["name"]: p for p in result["parts"]}
    assert (parts["Completeness"]["value"], parts["Completeness"]["records_affected"],
            parts["Completeness"]["issues"]) == (99.5, 1, 2)                       # two issues, one record
    assert parts["Validity"]["value"] == 99.5 and parts["Uniqueness"]["value"] == 100.0
    assert result["score"] == round(sum(p["value"] * p["weight"] for p in result["parts"]), 1) == 99.8
    assert (result["grade"], result["capped"], result["records_affected"], result["clean_pct"]) == \
        ("Good", False, 2, 99.0)
    assert sum(score.WEIGHTS.values()) == pytest.approx(1.0)
    assert list(score.WEIGHTS) == ["Completeness", "Validity", "Consistency", "Uniqueness", "Referential integrity",
                                   "Currentness", "Standardisation"]         # the catalogue's own dimensions


def test_a_high_issue_keeps_the_grade_below_good_and_an_empty_upload_is_clean():
    assert score.run_score(1000, [("sites", "S1", "Validity", "High")])["grade"] == "Fair"
    assert score.run_score(1000, [("sites", "S1", "Validity", "High")])["capped"] is True
    assert [score.grade(s, 0)[0] for s in (90, 89.9, 75, 74.9)] == ["Good", "Fair", "Fair", "Poor"]
    assert score.run_score(0, [])["score"] == 100.0 and score.clean_pct(5, 0) == 100.0


def test_a_score_or_share_with_any_issue_never_reads_100():
    """28 Oct, before the UAT: one issue in 3,000 records scored 99.96, shown as "100.0" beside the grade Fair."""
    one_high = score.run_score(3000, [("sites", "S1", "Validity", "High")])
    assert (one_high["score"], one_high["grade"], one_high["capped"]) == (99.9, "Fair", True)
    assert score.clean_pct(1, 100_000) == 99.99 and score.clean_pct(0, 100_000) == 100.0
    assert score.clean_pct(1, 3) == 66.66                                      # cut down, not rounded up
    assert score.floor_to(99.99999999, 1, perfect=False) == 99.9
    assert score.floor_to(42.0, 1, perfect=True) == 100.0                      # only a perfect one reads 100
    assert [logic.score_text(s, d) for s, d in ((99.96, 1), (99.6, 0), (100.0, 1), (100.0, 0), (68.0, 0))] == \
        ["99.9", "99", "100.0", "100", "68"]


def test_an_issue_is_placed_in_the_region_of_its_site_through_the_uploads_own_links():
    links = {"sectors": {"S1-1": "S1"}, "cells": {"C1": "S1-1"}, "equipment": {"E2": "S2"}, "transmission": {}}
    regions = {"S1": "Capital", "S2": "Northern", "S3": "Capitol"}                 # S3: a typing error
    found = [("cells", "C1", "Validity", "High"), ("sectors", "S1-1", "Consistency", "Medium"),
             ("equipment", "E2", "Currentness", "Low"), ("sites", "S3", "Validity", "Medium"),
             ("controllers", "RNC-01", "Validity", "Medium")]
    shown = {r["region"]: r for r in score.by_region(found, links, regions, {"RNC-01": "Muharraq"})}
    assert (shown["Capital"]["issues"], shown["Capital"]["high"], shown["Capital"]["sites_affected"]) == (2, 1, 1)
    assert shown["Capital"]["clean_pct"] == 0.0 and shown["Southern"] == {
        "region": "Southern", "sites": 0, "sites_affected": 0, "issues": 0, "high": 0, "clean_pct": 100.0}
    assert (shown["Muharraq"]["issues"], shown["Muharraq"]["sites"]) == (1, 0)      # a controller: no site
    assert (shown[score.NO_REGION]["issues"], shown[score.NO_REGION]["sites"]) == (1, 1)


# --------------------------------------------------------------------------- through the API

def quality(client, lab, run_id, who="auditor1"):
    return client.get(f"/validation/runs/{run_id}/quality", headers=lab["tokens"][who])


def test_the_api_scores_a_run_by_dimension_table_and_region_with_counts_only(client, lab):
    run = lab["run"]
    response = quality(client, lab, run["run_id"])
    assert response.status_code == 200, response.text
    body = response.json()
    batch = client.get(f"/datasets/{lab['batch_id']}", headers=lab["tokens"]["auditor1"]).json()
    assert body["records"] == batch["row_count"] and body["issues"] == run["issue_count"] > 0
    assert [p["name"] for p in body["parts"]] == list(score.WEIGHTS)
    assert sum(p["issues"] for p in body["parts"]) == body["issues"]
    assert sum(t["issues"] for t in body["tables"]) == sum(r["issues"] for r in body["regions"]) == body["issues"]
    assert sum(t["records"] for t in body["tables"]) == body["records"]
    assert {"Capital", "Muharraq", "Northern", "Southern"} <= {r["region"] for r in body["regions"]}
    assert body["high"] == run["by_severity"].get("High", 0) and (body["grade"] != "Good" or not body["high"])
    assert [h["run_id"] for h in body["history"]] == [run["run_id"]]
    assert set(body) == set(score_fields())                                         # no record value in it


def score_fields():
    return ["run_id", "batch_id", "kind", "as_of", "records", "issues", "high", "score", "grade", "capped",
            "records_affected", "clean_pct", "parts", "tables", "regions", "history"]


def test_the_score_rises_once_approved_corrections_are_applied_and_both_runs_are_in_the_history(client, lab):
    issue = issues(client, lab, "VR-01")[0]
    fields = [f for f in issue["field"].split(",") if f]
    for field in fields:
        value = {"latitude": "26.2", "longitude": "50.55"}.get(field, "Filled from the survey")
        proposed = propose(client, lab, "eng1", table=issue["table_name"], record_id=issue["record_id"],
                           action="update", field=field, proposed_value=value, issue_id=issue["issue_id"])
        if proposed.status_code == 201:
            assert decide(client, lab, "eng2", proposed.json()["request_id"]).status_code == 200
    corrected = corrected_run(client, lab)
    raw, after = (quality(client, lab, r).json() for r in (lab["run"]["run_id"], corrected["run_id"]))
    assert after["issues"] <= raw["issues"] and after["score"] >= raw["score"]
    assert [(h["run_id"], h["kind"]) for h in after["history"]] == [(lab["run"]["run_id"], "raw"),
                                                                     (corrected["run_id"], "corrected")]


def test_only_roles_that_read_validation_results_get_the_score(client, lab, people):
    assert client.get(f"/validation/runs/{lab['run']['run_id']}/quality",
                      headers=bearer(token_for(client, "intern1"))).status_code == 403
    assert quality(client, lab, 999_999).status_code == 404


# --------------------------------------------------------------------------- on the Data quality page

QUALITY = {
    "run_id": 11, "batch_id": 68, "kind": "corrected", "as_of": "2026-10-15", "records": 17346, "issues": 14,
    "high": 4, "score": 99.9, "grade": "Fair", "capped": True, "records_affected": 12, "clean_pct": 99.93,
    "parts": [{"name": n, "weight": w, "value": 99.98, "records_affected": 3 if n == "Validity" else 1,
               "issues": 2} for n, w in score.WEIGHTS.items()],
    "tables": [{"table": "sites", "records": 994, "issues": 9, "records_affected": 8, "clean_pct": 99.2}],
    "regions": [{"region": r, "sites": 250, "sites_affected": 2, "issues": 3, "high": 1, "clean_pct": 99.2}
                for r in score.REGIONS],
    "history": [{"run_id": 10, "batch_id": 68, "kind": "raw", "as_of": "2026-10-15", "issues": 15, "score": 99.8,
                 "grade": "Fair"},
                {"run_id": 11, "batch_id": 68, "kind": "corrected", "as_of": "2026-10-15", "issues": 14,
                 "score": 99.9, "grade": "Fair"}]}
RUN = {"run_id": 11, "batch_id": 68, "kind": "corrected", "issue_count": 14, "corrections_applied": 1,
       "started_by": "eng3", "as_of": "2026-10-15"}


def test_the_page_helpers_shape_the_score_without_streamlit():
    from dashboard import logic
    rows = logic.history_rows(QUALITY)
    assert [(r["check"], r["kind"], r["label"]) for r in rows] == [("Run 10", "as uploaded", ""),
                                                                    ("Run 11", "with corrections", "99.9")]
    assert logic.score_floor(rows) == 98 and logic.score_floor([]) == 99 and logic.score_floor([{"score": 0.4}]) == 0
    assert logic.part_line(QUALITY["parts"][1]) == ("Validity: 99.98% clean (3 records with such an issue; "
                                                     "weight 20%)")
    assert logic.part_line(QUALITY["parts"][0]).startswith("Completeness: 99.98% clean (1 record with")


def quality_page():
    from dashboard import views
    views.quality_page()


def test_the_data_quality_page_shows_the_score_its_parts_the_trend_regions_and_tables():
    testing = pytest.importorskip("streamlit.testing.v1")
    from tests.test_dashboard import FakeApi

    class QualityApi(FakeApi):
        def get(self, path: str, **params):
            if path == "/validation/runs":
                return [RUN]
            if path == "/validation/runs/11/quality":
                return QUALITY
            return super().get(path, **params)

    page = testing.AppTest.from_function(quality_page, default_timeout=30)
    page.session_state["api"] = QualityApi("Auditor")
    page.run()
    assert not page.exception
    assert "Quality of a check" in [s.value for s in page.subheader] and "Quality score" in [
        s.value for s in page.subheader]
    shown = {m.label: m.value for m in page.metric}
    assert (shown["Records checked"], shown["Issues"], shown["Records with no issue"], shown["High issues"]) == \
        ("17,346", "14", "99.93%", "4")
    assert [p.text for p in page.get("progress")][1].startswith("Validity: 99.98% clean")
    assert "Graded Fair, not Good: 4 High issue(s) left" in page.warning[0].value      # the grade is explained
    assert page.dataframe[0].value["table"].tolist() == ["sites"]

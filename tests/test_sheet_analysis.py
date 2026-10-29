"""Analysis of an uploaded sheet (quality/analysis.py): columns, spread, repeats, outliers and the score."""
import pytest

from quality import analysis
from quality.analysis import analyse
from quality.sheets import check_rows
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_check_site_sheet import clean_rows, save
from tests.test_rbac import people, token_for  # noqa: F401


def analysed(rows):
    return analyse(check_rows(rows, "test"))


def column(result, name):
    return next(c for c in result["columns"] if c["name"] == name)


def test_each_column_is_profiled_by_what_it_holds():
    rows = [["Site", "Height", "Updated", "Owner", "Note"]]
    for i in range(1, 11):
        rows.append([f"S{i:03d}", 20 + i, f"2026-{(i % 3) + 1:02d}-15", "Rented" if i % 4 else "Owned", None])
    result = analysed(rows)
    height = column(result, "Height")
    assert height["kind"] == "number" and height["filled"] == 10 and height["empty_pct"] == 0.0
    assert height["stats"] == {"min": 21.0, "max": 30.0, "mean": 25.5, "median": 25.5, "std": pytest.approx(2.872281)}
    assert len(height["histogram"]) == analysis.BINS and sum(b["count"] for b in height["histogram"]) == 10
    updated = column(result, "Updated")
    assert updated["kind"] == "date" and (updated["earliest"], updated["latest"]) == ("2026-01-15", "2026-03-15")
    assert [p["period"] for p in updated["timeline"]] == ["2026-01", "2026-02", "2026-03"]
    owner = column(result, "Owner")
    assert owner["kind"] == "text" and owner["distinct"] == 2
    assert owner["top_values"] == [{"value": "Rented", "count": 8}, {"value": "Owned", "count": 2}]
    note = column(result, "Note")
    assert note["kind"] == "empty" and note["empty_pct"] == 100.0
    assert column(result, "Site")["unique"] is True
    assert result["kinds"] == {"text": 2, "number": 1, "date": 1, "empty": 1}


def test_a_value_far_from_the_rest_is_listed_with_its_excel_row():
    rows = [["Site", "Height"]] + [[f"S{i}", 28 + i % 5] for i in range(20)] + [["S99", 300]]
    result = analysed(rows)
    assert result["outliers_total"] == 1 and column(result, "Height")["outliers"] == 1
    far = result["outliers"][0]
    assert (far["row"], far["column"], far["value"], far["side"]) == (22, "Height", 300.0, "high")
    assert far["limit"] < 300


def test_short_or_flat_columns_have_no_outliers():
    assert analysed([["Height"]] + [[30]] * 20)["outliers_total"] == 0            # no spread
    assert analysed([["Height"], [1], [2], [500]])["outliers_total"] == 0          # too few values


def test_repeated_rows_and_repeated_identifiers_are_found():
    rows = [["Site", "Region"]] + [[f"S{i:03d}", "North"] for i in range(40)]
    rows.append(["S005", "North"])                       # the whole row again (Excel row 42)
    rows.append(["S007", "South"])                       # only the identifier again
    result = analysed(rows)
    assert result["duplicate_rows"] == 1 and result["duplicate_examples"] == [{"row": 42, "same_as": 7}]
    [ids] = result["repeated_identifiers"]
    assert ids["column"] == "Site" and ids["values"] == 2
    assert {e["value"]: e["rows"] for e in ids["examples"]} == {"S005": [7, 42], "S007": [9, 43]}


def test_the_score_is_made_of_its_weighted_parts():
    result = analysed(clean_rows())                      # one of the 21 columns is empty in this layout
    quality = result["quality"]
    parts = {p["name"]: p["value"] for p in quality["parts"]}
    assert parts == {"completeness": pytest.approx(95.2, abs=0.1), "validity": 100.0, "uniqueness": 100.0,
                     "plausibility": 100.0}
    assert quality["score"] == pytest.approx(98.3, abs=0.1) and quality["grade"] == "Good"
    assert sum(analysis.SCORE_WEIGHTS.values()) == pytest.approx(1.0)


def test_rows_with_serious_problems_lower_the_score():
    rows = clean_rows()
    for row in rows[2:12]:
        row[7] = None                                    # ten sites without a latitude (High)
    quality = analysed(rows)["quality"]
    parts = {p["name"]: p["value"] for p in quality["parts"]}
    assert parts["validity"] == 66.6 and quality["score"] < 90                 # 2/3, cut down: never rounded up


def test_a_sheet_with_a_high_problem_is_never_good():
    rows = clean_rows(60)
    rows[2][7] = None                                    # one site without a latitude (High)
    quality = analysed(rows)["quality"]
    assert quality["score"] >= 90 and quality["grade"] == "Fair" and quality["capped"] is True
    assert analysed(clean_rows(60))["quality"]["capped"] is False


def test_lists_are_capped_and_values_cleaned():
    rows = [["Site", "Text"]] + [["S1", "same\x07" + "x" * 100]] * 70
    result = analysed(rows)
    assert result["duplicate_rows"] == 69 and len(result["duplicate_examples"]) == analysis.MAX_EXAMPLES
    shown = column(result, "Text")["top_values"][0]["value"]
    assert "\x07" not in shown and len(shown) == analysis.VALUE_LIMIT


def test_the_api_returns_the_analysis_with_the_check(client, people, tmp_path):
    data = save(tmp_path / "sheet.xlsx", clean_rows()).read_bytes()
    response = client.post("/sheets/check", files={"file": ("sites.xlsx", data, "application/octet-stream")},
                           headers=bearer(token_for(client, "eng1")))
    assert response.status_code == 200, response.text
    result = response.json()["analysis"]
    assert len(result["columns"]) == 21 and result["quality"]["grade"] == "Good"
    assert result["duplicate_rows"] == 0 and result["outliers"] == []

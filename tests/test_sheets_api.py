"""Checking one department sheet through the API: POST /sheets/check (TB-2, SR-10, SR-11)."""
import io
import zipfile

from sqlalchemy import func, select

from app.schema import audit_event, load_batch
from quality import sheets
from tests.test_auth import bearer, client, db  # noqa: F401  (shared fixtures)
from tests.test_check_site_sheet import clean_rows, save
from tests.test_rbac import people, token_for  # noqa: F401


def post(client, user, name, data, kind="application/octet-stream"):
    headers = bearer(token_for(client, user)) if user else {}
    return client.post("/sheets/check", files={"file": (name, data, kind)}, headers=headers)


def workbook(tmp_path, rows, formula_cells=()):
    return save(tmp_path / "sheet.xlsx", rows, formula_cells).read_bytes()


def test_an_engineer_checks_a_sheet_with_any_name_and_nothing_is_stored(client, db, people, tmp_path):
    with db.connect() as conn:
        batches = conn.execute(select(func.count()).select_from(load_batch)).scalar_one()
    response = post(client, "eng1", "Northern sites (final v2).xlsx", workbook(tmp_path, clean_rows()))
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["rows"], body["columns"], body["recognised"], body["issues_total"]) == (30, 21, 20, 0)
    assert body["by_severity"] == {"High": 0, "Medium": 0, "Low": 0, "Review": 0}
    assert len(body["rules"]) == 20 and body["skipped"] == [] and body["rules_version"] == "1.1"   # 1.1: links
    with db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(load_batch)).scalar_one() == batches   # not loaded
        logged = [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("sheet_checked")]
    assert logged == ["sheet_checked rows=30 issues=0 high=0 links_blocked=0 links_to_check=0 department=none "
                      "medium=0 low=0 review=0 score=98.3 grade=Good completeness=95.2 validity=100.0 "
                      "uniqueness=100.0 plausibility=100.0 username=eng1"]   # counts and the score only, no name


def test_problems_come_back_with_their_excel_rows_and_formulas_are_not_run(client, people, tmp_path):
    rows = clean_rows()
    rows[2][7] = None                                                         # Excel row 3: no latitude
    data = workbook(tmp_path, rows, formula_cells=[("E6", '=HYPERLINK("http://x","Saar")')])
    body = post(client, "analyst1", "sites.xlsx", data).json()
    found = {(p["rule_id"], p["row"]) for p in body["issues"]}
    assert found == {("SH-01", 3), ("SG-01", 6), ("SG-05", 6)} and body["by_severity"]["High"] == 2   # and its link
    formula = next(p for p in body["issues"] if p["rule_id"] == "SG-01")
    assert formula["value"].startswith("=HYPERLINK") and formula["severity"] == "High"


def test_a_csv_in_another_layout_runs_the_rules_it_can(client, people):
    data = "Site name,Lat,Long\nRiffa A,26.13,50.55\nRiffa B,29.00,50.55\n".encode()
    body = post(client, "eng1", "list.csv", data, "text/csv").json()
    assert {(p["rule_id"], p["row"]) for p in body["issues"]} == {("SH-05", 3)}
    assert "SH-04" in {s["rule_id"] for s in body["skipped"]}


def test_only_excel_or_csv_whose_content_matches_its_name(client, people, tmp_path):
    good = workbook(tmp_path, clean_rows(5))
    assert post(client, "eng1", "report.pdf", b"%PDF-1.7 ...").status_code == 415
    assert post(client, "eng1", "tool.exe", b"MZ\x90\x00").status_code == 415
    assert post(client, "eng1", "sites.xlsx", b"not a workbook at all").status_code == 415
    assert post(client, "eng1", "sites.csv", good).status_code == 415                  # a workbook named .csv
    macro = io.BytesIO()
    with zipfile.ZipFile(macro, "w") as package:
        package.writestr("[Content_Types].xml", "<Types/>")
        package.writestr("xl/workbook.xml", "<workbook/>")
        package.writestr("xl/vbaProject.bin", b"\x00" * 64)
    response = post(client, "eng1", "sites.xlsx", macro.getvalue())
    assert response.status_code == 415 and "macros" in response.json()["detail"]


def test_a_zip_bomb_or_an_oversized_file_is_refused_before_parsing(client, people, tmp_path, monkeypatch):
    monkeypatch.setattr(sheets, "MAX_UNZIPPED", 2000)                        # the real limit is 200 MB
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("xl/workbook.xml", "<workbook/>")
        package.writestr("xl/worksheets/sheet1.xml", "0" * 50_000)          # tiny packed, large unpacked
    response = post(client, "eng1", "sites.xlsx", bomb.getvalue())
    assert response.status_code == 413 and "unpacks" in response.json()["detail"]
    monkeypatch.setattr(sheets, "MAX_BYTES", 100)
    assert post(client, "eng1", "sites.xlsx", workbook(tmp_path, clean_rows(5))).status_code == 413


def test_a_sheet_made_to_keep_the_server_busy_is_stopped(client, people, tmp_path, monkeypatch):
    rows = clean_rows(40)
    for row in rows[2:]:
        row[7], row[8] = 26.2, 50.6                                          # every site at one spot
    monkeypatch.setattr(sheets, "MAX_PAIRS", 300)                            # the real limit is 1,000,000
    response = post(client, "eng1", "sites.xlsx", workbook(tmp_path, rows))
    assert response.status_code == 422 and "Too many sites close together" in response.json()["detail"]


def test_only_engineers_and_analysts_may_check_sheets(client, people, tmp_path):
    data = workbook(tmp_path, clean_rows(5))
    assert post(client, None, "sites.xlsx", data).status_code == 401
    for user in ("admin1", "auditor1", "intern1"):
        assert post(client, user, "sites.xlsx", data).status_code == 403
    assert post(client, "analyst1", "sites.xlsx", data).status_code == 200


def test_the_request_size_is_checked_before_the_body_is_read(client, people):
    response = client.post("/sheets/check", content=b"x", headers={**bearer(token_for(client, "eng1")),
                                                                 "content-length": str(22 * 1024 * 1024)})
    assert response.status_code == 413 and response.json()["detail"] == "Upload larger than 21 MB"


# --------------------------------------------------------------------------- department files (DC-55, TC-63)

def post_for(client, user, name, data, department):
    return client.post("/sheets/check", params={"department": department},
                       files={"file": (name, data, "application/octet-stream")}, headers=bearer(token_for(client, user)))


def listed(client, user, **params):
    return client.get("/sheets/checks", params=params, headers=bearer(token_for(client, user)))


def test_each_department_file_is_listed_with_its_own_score_and_never_its_name(client, db, people, tmp_path):
    assert post_for(client, "eng1", "RNP sites Ahmed.xlsx", workbook(tmp_path, clean_rows()), "RNP").status_code == 200
    poor = clean_rows()
    for row in poor[2:17]:
        row[7] = None                                                          # half the sites have no latitude
    assert post_for(client, "analyst1", "oss_export_final.xlsx", workbook(tmp_path, poor), "OSS").status_code == 200
    assert post(client, "eng1", "no department.xlsx", workbook(tmp_path, clean_rows())).status_code == 200

    response = listed(client, "eng1")
    assert response.status_code == 200, response.text
    oss, rnp = response.json()                                                 # newest first; none without a department
    assert (oss["department"], oss["checked_by"], oss["rows"], oss["high"]) == ("OSS", "analyst1", 30, 15)
    assert (oss["score"], oss["grade"]) == (80.0, "Fair")                      # this file's own score
    assert {p["name"]: p["value"] for p in oss["parts"]}["validity"] == 50.0    # 15 of 30 rows with a High problem
    assert [p["weight"] for p in oss["parts"]] == [0.35, 0.35, 0.15, 0.15]
    assert (rnp["department"], rnp["checked_by"], rnp["issues"], rnp["grade"]) == ("RNP", "eng1", 0, "Good")
    assert [c["department"] for c in listed(client, "auditor1", department="RNP").json()] == ["RNP"]
    assert listed(client, "eng1", department="TMC").json() == []

    with db.connect() as conn:
        messages = [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("sheet_checked")]
    text = " ".join(messages) + response.text
    assert "department=OSS" in text and "Ahmed" not in text and "oss_export" not in text   # no file name (PDPL)
    assert "Test Site" not in text and "XAB" not in text                       # and no value from the sheet


def test_a_department_outside_the_list_is_refused_and_nothing_is_checked(client, db, people, tmp_path):
    data = workbook(tmp_path, clean_rows(5))
    for department in ("Finance", "rnp", "RNP x", "Ahmed's team", ""):
        assert post_for(client, "eng1", "sites.xlsx", data, department).status_code == 422
    assert listed(client, "eng1", department="Finance").status_code == 422
    with db.connect() as conn:
        assert not [m for (m,) in conn.execute(select(audit_event.c.message)) if m.startswith("sheet_checked")]


def test_a_sheet_with_headings_and_no_data_is_refused_and_not_listed(client, db, people, tmp_path):
    """DC-58: an empty sheet was scored 15 (Poor) and listed under its department; now it is refused."""
    headings_only = clean_rows()[:2]                                          # the two heading rows of the layout
    for name, data in (("RNP empty.xlsx", workbook(tmp_path, headings_only)),
                       ("list.csv", b"Site name,Lat,Long\n"), ("blank rows.csv", b"Site name,Lat,Long\n,,\n,,\n")):
        response = post_for(client, "eng1", name, data, "RNP")
        assert response.status_code == 422, name
        assert response.json()["detail"] == "The sheet has headings but no data rows: there is nothing to check"
    assert listed(client, "eng1", department="RNP").json() == []              # no score for the department
    with db.connect() as conn:
        messages = [m for (m,) in conn.execute(select(audit_event.c.message))]
    assert not [m for m in messages if m.startswith("sheet_checked")]
    assert len([m for m in messages if m.startswith("sheet_rejected status=422")]) == 3   # who tried is still logged


def test_engineers_analysts_and_auditors_read_department_files_and_no_one_else(client, people):
    for user, expected in (("eng1", 200), ("analyst1", 200), ("auditor1", 200), ("admin1", 403), ("intern1", 403)):
        assert listed(client, user).status_code == expected, user
    assert client.get("/sheets/checks").status_code == 401


def test_only_a_complete_department_check_becomes_a_summary():
    from datetime import datetime, timezone

    from app.sheets import summary_of
    now = datetime.now(timezone.utc)
    full = ("sheet_checked rows=3 issues=1 high=1 links_blocked=0 links_to_check=0 department=MOBILE_DATA medium=0 "
            "low=0 review=0 score=80.0 grade=Fair completeness=90.0 validity=66.6 uniqueness=100.0 "
            "plausibility=100.0 username=eng1")
    summary = summary_of(7, now, "eng1", full)
    assert (summary.department, summary.score, summary.grade, summary.high) == ("Mobile Data", 80.0, "Fair", 1)
    assert summary_of(7, now, "eng1", full.replace("department=MOBILE_DATA", "department=none")) is None
    assert summary_of(7, now, "eng1", full.replace(" score=80.0", "")) is None           # an older or damaged event
    assert summary_of(7, now, "eng1", "sheet_checked rows=30 issues=0 high=0 links_blocked=0 links_to_check=0 "
                                     "username=eng1") is None                            # before DC-55


def test_the_dashboard_offers_the_same_departments_as_the_api():
    from app.sheets import DEPARTMENTS
    from dashboard import logic
    assert logic.DEPARTMENTS == DEPARTMENTS
    assert list(DEPARTMENTS.values()) == ["BSSCore", "Radio O&M", "RNP", "RAN Development", "TMC", "MPLS",
                                          "Mobile Data", "Voice Core", "OSS", "Power and Building Services"]

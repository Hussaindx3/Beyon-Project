"""Checking a department's site sheet as it is (tools/check_site_sheet.py, quality/sheet_rules.yaml)."""
import csv

import openpyxl
import pytest

from tests.test_import_site_list import CONTINUED, HEADINGS
from quality import sheets
from quality.sheets import SheetError
from tools import check_site_sheet as checker

TOWNS = [("Juffair", "Capital Province", 26.205, 50.595), ("Hidd", "Muharraq Province", 26.215, 50.649),
         ("Saar", "North Province", 26.188, 50.480)]


def clean_rows(n=30):
    """A sheet in the department's layout with no problem at all: sites about 55 m apart in three towns,
    every field filled from the agreed lists and consistent with the others."""
    rows = [list(HEADINGS), list(CONTINUED)]
    for i in range(1, n + 1):
        town, province, lat, lon = TOWNS[i % 3]
        k = i // 3
        rows.append([i, f"XAB{i:04d}", f"XAB4{i:04d}", f"XAB5{i:04d}", f"{town} Test Site {i:03d}",
                     f"Fictional Building {i}, Road {i}, Block {i}, {town}, Bahrain", province,
                     round(lat + (k % 5) * 0.0005, 6), round(lon + (k // 5) * 0.0005, 6), "OUTDOOR", "Macro",
                     "Inclusive EWA", "Yes", "Yes", None, "Fiber Cables", f"DUMMY_{i:06d}_1", "Monopole", 30,
                     "Rented", "Enclosure"])
    return rows


def save(path, rows, formula_cells=()):
    book = openpyxl.Workbook()
    for row in rows:
        book.active.append(row)
    for cell, formula in formula_cells:                   # a formula someone typed into a data cell
        book.active[cell] = formula
    book.save(path)
    return path


def found(result):
    return {(i.rule_id, i.row) for i in result["issues"]}


def test_a_clean_sheet_has_no_issue(tmp_path):
    result = checker.check(save(tmp_path / "sites.xlsx", clean_rows()))
    assert result["rows"] == 30 and result["matched"] == 20 and not result["skipped"]
    assert result["issues"] == []


def test_every_planted_problem_is_found_on_its_excel_row(tmp_path):
    rows = clean_rows()
    site = {n: rows[n + 1] for n in range(1, 31)}            # site n is on Excel row n + 2
    site[1][7] = None                                         # SH-01 empty latitude
    site[2][2] = "XAB40099"                                   # SH-04 4G ID of another site
    site[3][1], site[3][2], site[3][3] = "xab0003", "xab40003", "xab50003"   # SH-03 format
    site[5][1] = site[4][1]                                   # SH-02 3G ID twice
    site[6][7] = 27.5                                         # SH-05 outside Bahrain
    site[7][5], site[7][7], site[7][8] = site[10][5], site[10][7] + 0.0002, site[10][8]   # SH-06 (22 m, same address)
    site[9][6] = "Atlantis Province"                          # SH-08
    site[11][18] = "N/A"                                      # SH-09 N/A on a monopole
    site[12][18] = 500                                        # SH-09 500 m
    site[13][9] = "INDOOR"                                    # SH-10 indoor on a monopole
    site[14][13] = "No"                                       # SH-11 no owner operator named
    site[15][4] = "Saar Test Site 015 "                       # SG-02 trailing space
    site[16][7] = site[16][7] + 0.1                           # SH-07 11 km from its town
    site[17][19] = "OLO"                                      # SH-12 OLO but owned by Batelco
    rows.append(list(site[18]))                               # SG-03 a repeated row (and its IDs twice)
    path = save(tmp_path / "sites.xlsx", rows, formula_cells=[("E21", '=HYPERLINK("http://x","Saar")')])
    result = checker.check(path)
    assert found(result) == {
        ("SH-01", 3), ("SH-04", 4), ("SH-03", 5), ("SH-02", 7), ("SH-04", 7), ("SH-05", 8), ("SH-07", 8),
        ("SH-06", 12),
        ("SH-08", 11), ("SH-09", 13), ("SH-09", 14), ("SH-10", 15), ("SH-11", 16), ("SG-02", 17),
        ("SH-07", 18), ("SH-12", 19), ("SG-01", 21), ("SG-05", 21),           # site 19's name: a formula, http
        ("SH-02", 33), ("SG-03", 33), ("SH-06", 33), ("SH-15", 33)}           # the repeated row
    issue = next(i for i in result["issues"] if i.rule_id == "SG-01")
    assert issue.value.startswith("=HYPERLINK")                     # read as text, never evaluated


def test_the_report_workbook_never_holds_a_live_formula(tmp_path):
    rows = clean_rows()
    result = checker.check(save(tmp_path / "sites.xlsx", rows, formula_cells=[("E5", "=1+1")]))
    path = checker.write_report(result, tmp_path / "out")
    book = openpyxl.load_workbook(path)
    values = [c.value for row in book["Issues"].iter_rows() for c in row]
    assert "'=1+1" in values and "=1+1" not in values
    summary = {row[0]: row[4] for row in book["Summary"].iter_rows(min_row=2, values_only=True)}
    assert summary["SG-01"] == 1 and summary["SH-01"] == 0


def test_another_layout_runs_what_it_can_and_says_what_was_skipped(tmp_path):
    with (tmp_path / "list.csv").open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([["Site name", "Lat", "Long", "Owner"],
                                 ["Riffa A", "26.13", "50.55", "x"], ["Riffa A", "26.13", "50.55", "x"],
                                 ["Riffa B", "29.00", "50.55", "@cmd"]])
    result = checker.check(tmp_path / "list.csv")
    assert ("SH-05", 4) in found(result) and ("SH-02", 3) in found(result) and ("SG-03", 3) in found(result)
    assert ("SG-01", 4) in found(result)
    skipped = {rule_id for rule_id, _, _ in result["skipped"]}
    assert {"SH-03", "SH-04", "SH-09", "SH-12"} <= skipped and "SH-05" not in skipped
    assert "skipped: no column" in checker.summary_text(result)


def test_a_rule_file_with_an_unknown_check_is_refused(tmp_path):
    bad = tmp_path / "rules.yaml"
    bad.write_text("version: '1'\ncolumns: {lat: lat}\nrules:\n  - {id: X-1, name: x, severity: High, "
                   "action: x, check: run_this}\n")
    with pytest.raises(SheetError, match="unknown check"):
        checker.load_rules(bad)


def test_the_shipped_rules_load_and_every_check_exists():
    rules = checker.load_rules()
    assert rules["version"] == "1.1" and len(rules["sha256"]) == 64          # 1.1: link rules SG-04, SG-05 (25 Oct)
    assert {r["check"] for r in rules["rules"]} <= set(sheets.CHECKS)


def test_the_work_is_bounded_whatever_the_sheet_holds(monkeypatch):
    rows = clean_rows(60)
    for row in rows[2:]:
        row[7], row[8] = 26.2, 50.6                                      # every site at one spot
    result = sheets.check_rows(rows, "x")
    close = [i for i in result["issues"] if i.rule_id == "SH-15"]
    assert len(close) == 59 and len({i.row for i in close}) == 59        # each row reported once, not once per pair
    monkeypatch.setattr(sheets, "MAX_PAIRS", 500)                        # 60 rows at one spot = 1,770 pairs
    with pytest.raises(SheetError, match="Too many sites close together") as refused:
        sheets.check_rows(rows, "x")
    assert refused.value.status == 422
    monkeypatch.setattr(sheets, "MAX_PAIRS", 1_000_000)
    monkeypatch.setattr(sheets, "MAX_PROBLEMS", 50)
    with pytest.raises(SheetError, match="More than 50 problems"):
        sheets.check_rows(rows, "x")


def test_a_workbook_cannot_claim_a_larger_size_or_hold_too_many_cells(tmp_path, monkeypatch):
    import io
    import re
    import zipfile
    data = save(tmp_path / "sites.xlsx", clean_rows(3)).read_bytes()
    forged = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(forged, "w", zipfile.ZIP_DEFLATED) as out:
        for item in src.infolist():
            part = src.read(item.filename)
            if item.filename == "xl/worksheets/sheet1.xml":
                # openpyxl writes <dimension ref="A1:U5"/> or <dimension ref="A1:U5" /> (with or without lxml)
                part, changed = re.subn(rb'<dimension ref="[^"]*"\s*/>', b'<dimension ref="A1:XFD1048576"/>', part)
                assert changed == 1
            out.writestr(item, part)
    rows = sheets.read_bytes(forged.getvalue(), ".xlsx")
    assert len(rows) == 5 and max(len(r) for r in rows) == 21           # not padded to 16,384 columns
    monkeypatch.setattr(sheets, "MAX_CELLS", 50)
    with pytest.raises(SheetError, match="More than 50 cells") as refused:
        sheets.read_bytes(data, ".xlsx")
    assert refused.value.status == 413
    with pytest.raises(SheetError, match="More than 50 cells"):
        sheets.read_bytes(b"a,b,c,d,e,f,g,h,i,j\n" * 6, ".csv")

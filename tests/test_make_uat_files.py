"""The files for the session with RAN engineers (tools/make_uat_files.py; docs/uat_plan.md, task T2)."""
import hashlib

import pytest
from openpyxl import Workbook, load_workbook

from quality.sheets import Issue
from tools import make_uat_files as uat
from tools.check_site_sheet import check

HEADINGS = ["ID", "Site ID (3G)", "Site ID (4G)", "Site ID (5G)", "Site Name", "Address", "Province", "Lat", "Long",
            "Coverage", "Cabinet Type", "Power(EWA/Landlord/BTC DG/OLO DG/OLO EWA/FOC)", "Is it a shared",
            "If Yes, is site owned", "If no, which Operator", "Media", "Tag No/Donor", "Structure type",
            "Tower Structure Hight", "Owned/Rented/OLO", "Property Type"]


@pytest.fixture
def dummy_sheet(tmp_path):
    """A small sheet in the department's layout (two heading rows), every row clean: 150 m apart, one town."""
    book = Workbook()
    sheet = book.active
    sheet.append(HEADINGS)
    sheet.append([None] * 12 + [" site?", " by Batelco ?", "owns the site?"] + [None] * 6)
    for n in range(1, 31):
        sheet.append([n, f"XZO{n:04d}", f"XZO4{n:04d}", f"XZO5{n:04d}", f"Saar Test Site {n:03d}",
                      f"Fictional Building {100 + n}, Road {200 + n}, Block {300 + n}, Saar, Bahrain", "North Province",
                      round(26.18 + n % 6 * 0.0015, 6), round(50.48 + n // 6 * 0.0015, 6), "OUTDOOR", "Macro",
                      "BTC EWA", "No", "Yes", None, "Fiber Cables", f"DUMMY_{n}", "Monopole", 30, "Owned", "Enclosure"])
    path = tmp_path / "Bahrain_Dummy_Site_Database.xlsx"
    book.save(path)
    assert check(path)["issues"] == []                        # the starting point has no problem
    return path


def test_six_known_problems_are_planted_and_checked_with_the_sheet_check(dummy_sheet, tmp_path):
    original = hashlib.sha256(dummy_sheet.read_bytes()).hexdigest()
    edited, key, planted = uat.make(dummy_sheet, tmp_path / "uat")
    assert hashlib.sha256(dummy_sheet.read_bytes()).hexdigest() == original      # the original is only read
    found = {(i.rule_id, i.row) for i in check(edited)["issues"]}
    assert {(item.rule, row) for item, row in planted} <= found and len(planted) == 6
    assert {item.rule for item, _ in planted} == {"SH-01", "SH-02", "SH-05", "SG-01", "SG-04", "SG-05"}
    links = [c.hyperlink.target for row in load_workbook(edited).active.iter_rows() for c in row if c.hyperlink]
    assert sorted(links) == sorted([uat.HTTP_LINK, uat.SHARE_LINK])
    assert ".invalid/" in uat.SHARE_LINK and "192.0.2.10" in uat.HTTP_LINK          # names that can never be real
    text = key.read_text(encoding="utf-8")
    assert "never shown to a participant" in text and all(f"| {row} |" in text for _, row in planted)


def test_the_rows_are_spread_and_never_ones_with_a_problem_of_their_own():
    rows = uat.choose_rows(3, 102, busy={10, 20, 30}, count=7)
    assert len(set(rows)) == 7 and not {10, 20, 30} & set(rows) and rows == sorted(rows)
    with pytest.raises(uat.Problem):
        uat.choose_rows(3, 10, busy=set(), count=7)


def test_an_unexpected_or_missing_problem_keeps_no_file():
    plants = [(uat.PLANTS[0], 5)]
    expected = Issue("SH-01", "High", 5, "XZO0003", "Province", "", "Province is empty")
    assert uat.verify([], [expected], plants) == [expected]
    with pytest.raises(uat.Problem, match="unexpected"):
        uat.verify([], [expected, Issue("SH-08", "Medium", 9, "", "Coverage", "x", "")], plants)
    with pytest.raises(uat.Problem, match="missing"):
        uat.verify([], [], plants)


def test_a_sheet_in_another_layout_is_refused(tmp_path):
    book = Workbook()
    book.active.append(["Name", "Value"])
    book.active.append(["a", 1])
    path = tmp_path / "other.xlsx"
    book.save(path)
    with pytest.raises(uat.Problem):
        uat.make(path, tmp_path / "uat")

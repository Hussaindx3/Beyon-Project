"""Importing another team's site sheet into the data dictionary (tools/import_site_list.py)."""
import csv
import random
from datetime import date

import openpyxl
import pytest

from data_generator.drift import read_dataset
from quality.anomalies import detect, load_anomaly_catalogue
from quality.anomaly_eval import benign_false_alarms
from quality.anomaly_eval import evaluate as evaluate_anomalies
from quality.engine import load_catalogue, validate
from quality.evaluate import evaluate as evaluate_rules
from quality import sheets
from quality.sheets import SheetError
from tools import import_site_list as importer

AS_OF = date(2026, 10, 14)
HEADINGS = ["ID", "Site ID (3G)", "Site ID (4G)", "Site ID (5G)", "Site Name", "Address", "Province", "Lat", "Long",
            "Coverage", "Cabinet Type", "Power(EWA/Landlord/BTC DG/OLO DG/OLO EWA/FOC)", "Is it a shared",
            "If Yes, is site owned", "If no, which Operator", "Media", "Tag No/Donor", "Structure type",
            "Tower Structure Hight", "Owned/Rented/OLO", "Property Type"]
CONTINUED = [None] * 12 + [" site?", " by Batelco ?", "owns the site?"] + [None] * 6
PROVINCES = [("Capital Province", "Juffair", 26.18, 50.55), ("Muharraq Province", "Hidd", 26.22, 50.60),
             ("North Province", "Saar", 26.12, 50.45), ("South Province", "Awali", 25.95, 50.50)]


def sheet(n=400):
    """An invented sheet in the other team's layout (the heading continues on a second row).
    Sites sit on a grid about 300 m apart, so no two are probable duplicates (VR-07)."""
    rng = random.Random(3)  # nosec B311 - test data
    rows = [HEADINGS, CONTINUED]
    for i in range(1, n + 1):
        province, town, lat, lon = PROVINCES[i % 4]
        prefix = "X" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(2))
        coverage, cabinet = rng.choice([("OUTDOOR", "Macro"), ("OUTDOOR", "Micro"), ("INDOOR", "IBS"),
                                        ("Small Cell (Outdoor)", "Street Level")])
        owned = rng.choice(["Yes", "No"])
        rows.append([i, f"{prefix}{i:04d}", f"{prefix}4{i:04d}", f"{prefix}5{i:04d}", f"{town} Test Site {i:03d}",
                     f"Fictional Building {i}, {town}, Bahrain", province,
                     round(lat + (i // 4 // 20) * 0.003, 6), round(lon + (i // 4 % 20) * 0.003, 6),
                     coverage, cabinet, rng.choice(["Inclusive EWA", "FOC", "Landlord"]), rng.choice(["Yes", "No"]),
                     owned, None if owned == "Yes" else rng.choice(["STC", "ZAIN"]),
                     rng.choice(["Fiber Cables", "Microwave link", "Bnet", "GPON"]), f"DUMMY_{i}",
                     rng.choice(["Roof Top Mast", "Monopole", "IBS"]), rng.choice([20, 30, "N/A"]),
                     rng.choice(["Rented", "OLO", "Owned", "FOC"]), rng.choice(["Enclosure", "Shelter"])])
    return rows


def xlsx(path, rows):
    book = openpyxl.Workbook()
    for row in rows:
        book.active.append(row)
    book.save(path)
    return path


def test_the_sheet_is_converted_and_passes_every_rule_as_delivered(tmp_path):
    summary = importer.run(xlsx(tmp_path / "sites.xlsx", sheet()), tmp_path / "out", 42, AS_OF)
    assert summary["tables"]["sites"] == 400 and summary["sheet"]["3G, 4G and 5G site IDs consistent"] == 400
    delivered = read_dataset(tmp_path / "out" / "1_as_delivered")
    assert {s["site_id"][:7] for s in delivered["sites"]} == {"BH-CAP-", "BH-MUH-", "BH-NOR-", "BH-SOU-"}
    assert delivered["sites"][0]["site_id"] == "BH-MUH-5001"                     # sheet ID 1, Muharraq
    assert all(c["technology"] in ("3G", "4G", "5G") for c in delivered["cells"])     # 3G, 4G and 5G site IDs
    assert validate(delivered, load_catalogue(), AS_OF) == []
    with (tmp_path / "out" / "id_map.csv").open(newline="") as f:          # the original IDs stay outside the tool
        first = next(csv.DictReader(f))
    assert first["source_id_3g"].endswith("0001") and first["site_id"].endswith("-5001")


def test_one_known_error_of_each_type_is_found_and_next_month_shows_each_anomaly(tmp_path):
    importer.run(xlsx(tmp_path / "sites.xlsx", sheet()), tmp_path / "out", 42, AS_OF)
    tested, following = tmp_path / "out" / "2_with_test_errors", tmp_path / "out" / "3_next_month"
    with (tested / "ground_truth.csv").open(newline="") as f:
        truth = list(csv.DictReader(f))
    scores = evaluate_rules(validate(read_dataset(tested), load_catalogue(), AS_OF), truth)["totals"]
    assert (scores["injected"], scores["detected"], scores["false_alarms"]) == (14, 14, 0)

    nxt = read_dataset(following)
    assert {s["region"] for s in nxt["sites"] if s["region"]} == {"Northern"}    # one region's export
    with (following / "anomaly_truth.csv").open(newline="") as f:
        anomalies = list(csv.DictReader(f))
    findings = detect(nxt, read_dataset(tested), load_anomaly_catalogue())
    overall = evaluate_anomalies(findings, anomalies)["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"]) == (6, 0, 0)
    assert benign_false_alarms(findings, anomalies) == (5, 0)
    assert not [f for f in findings if f.detector_id == "AN-05"]      # a partial export: no site is "missing"


def test_a_csv_copy_of_the_sheet_gives_the_same_result(tmp_path):
    rows = sheet(60)
    with (tmp_path / "sites.csv").open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([["" if v is None else v for v in row] for row in rows])
    from_csv = importer.run(tmp_path / "sites.csv", tmp_path / "a", 42, AS_OF)
    from_xlsx = importer.run(xlsx(tmp_path / "sites.xlsx", rows), tmp_path / "b", 42, AS_OF)
    assert from_csv["tables"] == from_xlsx["tables"]
    assert (tmp_path / "a" / "1_as_delivered" / "sites.csv").read_text() == \
        (tmp_path / "b" / "1_as_delivered" / "sites.csv").read_text()


def test_unknown_or_unsafe_values_are_left_for_the_rules_not_guessed(tmp_path):
    rows = sheet(40)
    rows[2][6] = "Atlantis Province"                     # unknown province
    rows[3][9] = "UNDERWATER"                            # unknown coverage
    rows[4][4] = "Saar\x1b Test\x07 Site"                # control characters
    rows[5][7] = "=HYPERLINK(\"http://x\")"              # a formula, never evaluated: not a number
    with (tmp_path / "sites.csv").open("w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([["" if v is None else v for v in row] for row in rows])
    importer.run(tmp_path / "sites.csv", tmp_path / "out", 42, AS_OF)
    sites = read_dataset(tmp_path / "out" / "1_as_delivered")["sites"]
    assert sites[0]["region"] == "" and sites[0]["site_id"].startswith("BH-UNK-")
    assert sites[1]["site_type"] == ""
    assert sites[2]["site_name"] == "Saar  Test  Site"
    assert sites[3]["latitude"] == ""
    found = {(i.rule_id, i.record_id) for i in validate(read_dataset(tmp_path / "out" / "1_as_delivered"),
                                                         load_catalogue(), AS_OF)}
    assert ("VR-01", sites[0]["site_id"]) in found and ("VR-08", sites[0]["site_id"]) in found
    assert ("VR-01", sites[1]["site_id"]) in found and ("VR-01", sites[3]["site_id"]) in found


def test_only_xlsx_or_csv_and_never_too_large(tmp_path, monkeypatch):
    for name in ("sites.xlsm", "sites.xls", "sites.json"):
        (tmp_path / name).write_bytes(b"x")
        with pytest.raises(SheetError, match=r"Only Excel \(.xlsx\) or CSV"):
            importer.read_rows(tmp_path / name)
    monkeypatch.setattr(sheets, "MAX_BYTES", 10)
    with pytest.raises(SheetError, match="larger than"):
        importer.read_rows(xlsx(tmp_path / "sites.xlsx", sheet(5)))


def test_a_workbook_is_never_read_without_the_xml_guard(tmp_path, monkeypatch):
    import openpyxl.xml
    path = xlsx(tmp_path / "sites.xlsx", sheet(5))
    monkeypatch.setattr(openpyxl.xml, "DEFUSEDXML", False)
    with pytest.raises(SheetError, match="defusedxml"):
        importer.read_rows(path)


def test_a_formula_in_the_workbook_is_never_evaluated(tmp_path):
    rows = sheet(8)
    rows[2][7] = "=26.1+0.1"                             # a formula where a latitude should be
    importer.run(xlsx(tmp_path / "sites.xlsx", rows), tmp_path / "out", 42, AS_OF)
    assert read_dataset(tmp_path / "out" / "1_as_delivered")["sites"][0]["latitude"] == ""

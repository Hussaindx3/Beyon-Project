"""Import a site list kept in another team's format into the project's data dictionary.

    python -m tools.import_site_list "C:\\Users\\me\\Documents\\Bahrain_Dummy_Site_Database.xlsx" --out data/dummy

Every department keeps its own copy of the RAN data in its own format; the six tables of
docs/data_dictionary.md are the one agreed format. This command maps a department's site sheet
(one row per site: site IDs for 3G, 4G and 5G, name, province, coordinates, coverage, cabinet,
power, sharing, media, structure, ownership ...) onto those tables and writes three folders:

  1_as_delivered/      the sheet converted, nothing changed: what the rules say about it as it is
  2_with_test_errors/  the same with one known error of each type (E1-E14) and the answer key,
                       to show and measure what the validation rules find
  3_next_month/        next month's export from the Northern region only, with one anomaly and one
                       normal change of each kind and their answer key, for the anomaly detectors

Taken from the sheet: site name, region (Province), coordinates, site type (Coverage and Cabinet
Type), the technologies (a 3G, 4G and 5G site ID means the site carries all three), the
transmission medium (Media) and, as the access note, the structure, property type and power
source. The sheet has no status, dates, sectors, cells or equipment: they are invented with a
fixed seed, like the rest of the synthetic data. Landlords are numbered placeholders whose phone
format no real number has (PDPL). import_report.txt lists every mapping and every count.

Security behaviour (the workbook comes from outside the project, so it is untrusted input):
* only .xlsx (a format that cannot hold macros) or .csv, at most 20 MB and 100,000 rows;
* the workbook is read only if openpyxl uses defusedxml (no XML entity expansion, no external
  entities), read-only, values only: a formula is never evaluated;
* control characters are removed from every value and long values are cut; an unknown province,
  coverage or medium is left empty, so the rules report it instead of the import guessing;
* the original site IDs are written only to id_map.csv next to the output; nothing leaves this
  computer, and the output still goes through every check of the upload.
"""
import argparse
import csv
import random
import re
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

from data_generator import reference as ref
from data_generator.drift import TABLES, TRUTH_FIELDS, drift, read_dataset, read_header, touched_by_errors
from data_generator.generate import Dataset, inject_detail_errors, inject_errors, pick, save, write_csv

MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = 100_000
FIRST_NUMBER = 5000            # sites BH-NOR-5001..., units EQ-500001..., links TX-50001...: no ID shared
SEED_OFFSET = 271_828          # with the main dataset (from 0001) or the demo dataset (from 7001)
NEXT_MONTH_REGION = "NOR"      # a regional export: AN-05 (site missing) rightly treats it as partial

# Columns of the sheet, found by the start of their heading (case does not matter)
COLUMNS = {
    "number": "id", "id_3g": "site id (3g)", "id_4g": "site id (4g)", "id_5g": "site id (5g)",
    "name": "site name", "address": "address", "province": "province", "lat": "lat", "lon": "long",
    "coverage": "coverage", "cabinet": "cabinet type", "power": "power", "shared": "is it a shared",
    "batelco_owned": "if yes, is site owned", "operator": "if no, which operator", "media": "media",
    "tag": "tag no", "structure": "structure type", "height": "tower structure", "ownership": "owned/rented",
    "property": "property type",
}
PROVINCES = {"capital": "CAP", "muharraq": "MUH", "north": "NOR", "northern": "NOR",
             "south": "SOU", "southern": "SOU"}
MEDIA = {"fiber cables": "Fibre", "fibre cables": "Fibre", "fiber": "Fibre", "fibre": "Fibre",
         "bnet": "Fibre", "gpon": "Fibre", "microwave link": "Microwave", "microwave": "Microwave"}
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


# --------------------------------------------------------------------------- reading the sheet

def clean(value, limit: int = 200) -> str:
    """A value as safe text: no control characters, trimmed, at most `limit` characters."""
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return CONTROL.sub(" ", str(value)).strip()[:limit]


def read_rows(path: Path, keep_formulas: bool = False) -> list:
    """The sheet's rows as lists of cell values, header rows included. A formula is never evaluated:
    by default its last saved value is read, with keep_formulas its text (to report it)."""
    if path.stat().st_size > MAX_BYTES:
        raise SystemExit(f"{path.name} is larger than {MAX_BYTES // 2**20} MB")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as f:
            rows = [row for _, row in zip(range(MAX_ROWS + 3), csv.reader(f))]
    elif suffix == ".xlsx":
        try:
            import openpyxl
            from openpyxl.xml import DEFUSEDXML
        except ImportError:
            raise SystemExit("Reading .xlsx needs openpyxl: .venv\\Scripts\\pip install -r requirements-dev.txt")
        if not DEFUSEDXML:              # fail closed: never parse an outside workbook without the XML guard
            raise SystemExit("defusedxml is not installed: .venv\\Scripts\\pip install -r requirements-dev.txt")
        book = openpyxl.load_workbook(path, read_only=True, data_only=not keep_formulas)
        try:
            sheet = book.worksheets[0]
            rows = [list(row) for _, row in zip(range(MAX_ROWS + 3), sheet.iter_rows(values_only=True))]
        finally:
            book.close()
    else:
        raise SystemExit("Only .xlsx or .csv files are accepted")
    if len(rows) > MAX_ROWS + 2:
        raise SystemExit(f"More than {MAX_ROWS:,} rows: split the file")
    return rows


def split_header(rows: list) -> tuple:
    """(headings, data rows, number of heading rows). A heading may continue on a second row whose
    first cell is empty (" site?" under "Is it a shared")."""
    if not rows:
        raise SystemExit("The sheet is empty")
    headings = [clean(h) for h in rows[0]]
    body, header_rows = rows[1:], 1
    if body and not clean(body[0][0] if body[0] else ""):
        headings = [f"{h} {clean(c)}".strip() for h, c in zip(headings, list(body[0]) + [""] * len(headings))]
        body, header_rows = body[1:], 2
    return headings, body, header_rows


def parse(rows: list) -> list:
    """One dictionary per site, with the keys of COLUMNS."""
    headings, body, _ = split_header(rows)
    headings = [h.lower() for h in headings]
    index = {}
    for key, start in COLUMNS.items():
        found = [i for i, h in enumerate(headings) if h.startswith(start)]
        if not found:
            raise SystemExit(f"Column not found: a heading starting with '{start}'")
        index[key] = found[0]
    sites = []
    for row in body:
        row = list(row) + [None] * (len(headings) - len(row))
        if not any(clean(v) for v in row):
            continue
        sites.append({key: row[i] for key, i in index.items()})
    return sites


# --------------------------------------------------------------------------- mapping onto the data dictionary

def coordinate(value, report: Counter):
    """A number with 6 decimals, or empty (VR-01 then reports it) when the cell is not a number."""
    try:
        return round(float(clean(value)), 6)
    except ValueError:
        report["coordinate that is not a number (left empty)"] += 1
        return ""


def site_type(coverage: str, cabinet: str) -> str:
    coverage, cabinet = coverage.lower(), cabinet.lower()
    if coverage.startswith("small cell"):
        return "Small Cell"
    if coverage == "indoor":
        return "Indoor"
    if coverage == "outdoor":
        return "Macro" if cabinet in ("macro", "standalone sites") else "Micro"
    return ""                                   # unknown: left empty, so VR-01 reports it


def landlord(row: dict, number: int) -> str:
    ownership = clean(row["ownership"]).lower()
    if ownership == "owned":
        return "Batelco (own site)"
    if ownership == "olo":
        return f"{clean(row['operator']) or 'Other operator'} (site owner)"
    return f"Landlord {number:04d}"             # rented or free of charge: an invented, numbered landlord


def convert(raw_sites: list, seed: int, as_of: date) -> tuple:
    """(Dataset, id map, report counters). Every invented value comes from one seeded generator."""
    # A seeded generator on purpose: the same sheet and seed give the same dataset, not security
    # (Bandit B311 reviewed 13 Oct)
    rng = random.Random(seed + SEED_OFFSET)  # nosec B311
    ds, id_map, report = Dataset(), [], Counter()
    controller_for = {}
    for n, (code, (region, _, _)) in enumerate(ref.REGIONS.items(), start=1):
        for ctype in ("BSC", "RNC"):
            cid = f"{ctype}-{n:02d}"
            ds.controllers.append({"controller_id": cid, "controller_type": ctype, "region": region,
                                   "status": "Active"})
            controller_for[(code, ctype)] = cid
    eq_counter, tx_counter = FIRST_NUMBER * 100, FIRST_NUMBER * 10
    seen = set()

    for raw in raw_sites:
        try:
            number = int(clean(raw["number"]))
        except ValueError:
            report["row without a numeric ID (skipped)"] += 1
            continue
        if number in seen or not 0 < number < 10_000 - FIRST_NUMBER:
            report["repeated or out-of-range ID (skipped)"] += 1
            continue
        seen.add(number)
        code = PROVINCES.get(clean(raw["province"]).lower().replace(" province", ""), "")
        if not code:
            report["unknown province (region left empty)"] += 1
        site_id = f"BH-{code or 'UNK'}-{FIRST_NUMBER + number:04d}"
        stype = site_type(clean(raw["coverage"]), clean(raw["cabinet"]))
        report[f"site type {stype or '(unknown)'}"] += 1
        status = pick(rng, ref.SITE_STATUS)                       # not in the sheet: invented
        choices, weights = ref.SECTORS_BY_TYPE.get(stype or "Micro")
        num_sectors = rng.choices(choices, weights)[0]
        techs = [t for t, key in (("3G", "id_3g"), ("4G", "id_4g"), ("5G", "id_5g")) if clean(raw[key])]
        if "5G" in techs and "4G" not in techs:
            report["5G without a 4G site ID"] += 1
        access = "; ".join(filter(None, [clean(raw["structure"]), clean(raw["property"]),
                                         f"power: {clean(raw['power'])}" if clean(raw["power"]) else ""]))
        ds.sites.append({
            "site_id": site_id, "site_name": clean(raw["name"], 100),
            "region": ref.REGIONS[code][0] if code else "",
            "latitude": coordinate(raw["lat"], report), "longitude": coordinate(raw["lon"], report),
            "site_type": stype, "status": status, "num_sectors": num_sectors,
            "on_air_date": "" if status == "Planned" else (as_of - timedelta(days=rng.randint(200, 4000))).isoformat(),
            "last_updated": (as_of - timedelta(days=rng.randint(0, 540))).isoformat(),
            "access_info": access[:300],
            "landlord_name": landlord(raw, number),
            "landlord_phone": f"+973 0{rng.randint(0, 999):03d} {rng.randint(0, 9999):04d}",
        })
        id_map.append({"site_id": site_id, "source_number": number, "source_id_3g": clean(raw["id_3g"]),
                       "source_id_4g": clean(raw["id_4g"]), "source_id_5g": clean(raw["id_5g"])})

        for s in range(1, num_sectors + 1):
            sector_id = f"{site_id}-S{s}"
            ds.sectors.append({"sector_id": sector_id, "site_id": site_id, "sector_number": s,
                               "azimuth": int((360 / num_sectors * (s - 1) + rng.randint(-15, 15)) % 360)})
            for tech in techs:
                band = rng.choice(ref.BANDS[tech])
                ctype = ref.CONTROLLER_FOR_TECH[tech]
                cell_status = {"Decommissioned": "Decommissioned", "Planned": "Locked"}.get(status, "Active")
                ds.cells.append({"cell_id": f"{sector_id}-{tech}-{band}", "sector_id": sector_id,
                                 "technology": tech, "band": band,
                                 "controller_id": controller_for[(code, ctype)] if ctype and code else "",
                                 "status": cell_status})

        vendor = rng.choice(ref.VENDORS)
        eq_status = {"Active": "Active", "Planned": "Spare", "Decommissioned": "Decommissioned"}[status]
        for eq_type, short in [("Baseband", "BB")] + [("Radio Unit", "RU"), ("Antenna", "AN")] * num_sectors:
            eq_counter += 1
            ds.equipment.append({"equipment_id": f"EQ-{eq_counter:06d}", "site_id": site_id,
                                 "equipment_type": eq_type, "vendor": vendor,
                                 "model": f"{vendor[-1]}{short}-{rng.randint(100, 999)}",
                                 "serial_number": f"SN{rng.randint(10**9, 10**10 - 1)}",
                                 "supported_technologies": "/".join(techs), "status": eq_status})

        medium = MEDIA.get(clean(raw["media"]).lower(), "")
        report[f"medium {clean(raw['media']) or '(empty)'} -> {medium or '(unknown, left empty)'}"] += 1
        if status != "Planned":                                   # a planned site has no link yet
            tx_counter += 1
            ds.transmission.append({"link_id": f"TX-{tx_counter:05d}", "site_id": site_id,
                                    "far_end_id": f"HUB-{code or 'UNK'}-{rng.randint(1, 3):02d}",
                                    "medium": medium,
                                    "capacity_mbps": rng.choice([300, 1000, 2500]) if medium == "Fibre"
                                    else rng.choice([100, 300]),
                                    "status": "Decommissioned" if status == "Decommissioned" else "Active"})
    return ds, id_map, report


def sheet_findings(raw_sites: list) -> dict:
    """Facts about the sheet itself, including what the project's rules do not cover yet."""
    rows = [{k: clean(v) for k, v in r.items()} for r in raw_sites]
    out = {"sites in the sheet": len(rows)}
    ids_ok = 0
    for r in rows:
        m = re.fullmatch(r"([A-Z]{3})(\d{4})", r["id_3g"])
        ids_ok += bool(m and r["id_4g"] == f"{m.group(1)}4{m.group(2)}" and r["id_5g"] == f"{m.group(1)}5{m.group(2)}")
    out["3G, 4G and 5G site IDs consistent"] = ids_ok
    out["repeated site names"] = sum(c - 1 for c in Counter(r["name"] for r in rows).values() if c > 1)
    tags = Counter(r["tag"] for r in rows)
    value, times = tags.most_common(1)[0] if tags else ("", 0)
    out["most repeated Tag No/Donor value"] = f"{value} x{times}" if times > 1 else "none repeated"
    # Questions for the data owner (not checked by the rules until the meaning is confirmed)
    out["question: ownership 'Owned' but 'owned by Batelco' = No"] = sum(
        r["ownership"].lower() == "owned" and r["batelco_owned"].lower() == "no" for r in rows)
    out["question: ownership 'OLO' but 'owned by Batelco' = Yes"] = sum(
        r["ownership"].lower() == "olo" and r["batelco_owned"].lower() == "yes" for r in rows)
    out["question: not shared, but another operator owns the site"] = sum(
        r["shared"].lower() == "no" and bool(r["operator"]) for r in rows)
    out["question: tower height 'N/A' on an outdoor structure"] = sum(
        r["height"].upper() == "N/A" and r["coverage"].lower() == "outdoor" for r in rows)
    return out


# --------------------------------------------------------------------------- output

def region_only(data: dict, code: str) -> dict:
    """The tables of one region only: what a regional team would export."""
    keep = {s["site_id"] for s in data["sites"] if s["site_id"].startswith(f"BH-{code}-")}
    sectors = {s["sector_id"] for s in data["sectors"] if s["site_id"] in keep}
    region = ref.REGIONS[code][0]
    return {"controllers": [c for c in data["controllers"] if c["region"] == region],
            "sites": [s for s in data["sites"] if s["site_id"] in keep],
            "sectors": [s for s in data["sectors"] if s["site_id"] in keep],
            "cells": [c for c in data["cells"] if c["sector_id"] in sectors],
            "equipment": [e for e in data["equipment"] if e["site_id"] in keep],
            "transmission": [t for t in data["transmission"] if t["site_id"] in keep]}


def run(source: Path, out: Path, seed: int = 42, as_of: date | None = None) -> dict:
    as_of = as_of or date.today()
    raw_sites = parse(read_rows(source))
    ds, id_map, counts = convert(raw_sites, seed, as_of)
    delivered, tested, following = out / "1_as_delivered", out / "2_with_test_errors", out / "3_next_month"
    save(ds, delivered)
    (delivered / "ground_truth.csv").unlink()                     # nothing was injected here
    write_csv(out / "id_map.csv", id_map)

    # The same data with one known error of each type (seeded, like the demo dataset)
    test = Dataset(**{name: [dict(r) for r in getattr(ds, name)] for name in TABLES})
    # Seeded on purpose: the same sheet gives the same test data (Bandit B311 reviewed 13 Oct)
    rng = random.Random(seed + SEED_OFFSET + 1)  # nosec B311
    inject_errors(test, rng, as_of, each=1)
    inject_detail_errors(test, rng, each=1)
    save(test, tested)

    # Next month: the Northern region's export with one anomaly and one normal change of each kind
    regional = region_only(read_dataset(tested), NEXT_MONTH_REGION)
    # Seeded on purpose: the same sheet gives the same export (Bandit B311 reviewed 13 Oct)
    drift_rng = random.Random(seed + 7)  # nosec B311
    data, truth = drift(regional, touched_by_errors(tested), drift_rng, each=1)
    following.mkdir(parents=True, exist_ok=True)
    for name in TABLES:
        write_csv(following / f"{name}.csv", data[name], read_header(tested / f"{name}.csv"))
    write_csv(following / "anomaly_truth.csv", truth, TRUTH_FIELDS)

    anomalies = sum(row["expected_detector"] != "none" for row in truth)
    summary = {"source": source.name, "sheet": sheet_findings(raw_sites), "mapping": dict(sorted(counts.items())),
               "tables": {name: len(getattr(ds, name)) for name in TABLES},
               "test_errors": len(test.ground_truth),
               "next_month": {"sites": len(data["sites"]), "anomalies": anomalies,
                              "normal_changes": len(truth) - anomalies}}
    (out / "import_report.txt").write_text(report_text(summary), encoding="utf-8")
    return summary


def report_text(s: dict) -> str:
    lines = [f"Import of {s['source']}", "", "The sheet"] + [f"  {k}: {v}" for k, v in s["sheet"].items()]
    lines += ["", "Mapping onto the data dictionary"] + [f"  {k}: {v}" for k, v in s["mapping"].items()]
    lines += ["  invented (not in the sheet): status, dates, sectors, cells, equipment, links, landlord phone",
              "", "Tables written (1_as_delivered)"] + [f"  {k:<13} {v:>7,}" for k, v in s["tables"].items()]
    lines += ["", f"2_with_test_errors: {s['test_errors']} known errors (ground_truth.csv)",
              f"3_next_month: {s['next_month']['sites']} Northern sites, {s['next_month']['anomalies']} anomalies "
              f"and {s['next_month']['normal_changes']} normal changes (anomaly_truth.csv)", ""]
    return "\n".join(lines)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Import another team's site sheet into the data dictionary.")
    parser.add_argument("source", help="the sheet (.xlsx or .csv)")
    parser.add_argument("--out", default="data/import", help="output folder (default: data/import)")
    parser.add_argument("--seed", type=int, default=42, help="seed for the invented values (default 42)")
    parser.add_argument("--as-of", default=None, help="reference date YYYY-MM-DD (default: today)")
    args = parser.parse_args(argv)
    run(Path(args.source), Path(args.out), args.seed,
                  date.fromisoformat(args.as_of) if args.as_of else None)
    print((Path(args.out) / "import_report.txt").read_text(encoding="utf-8"))
    print(f"Written to '{args.out}/': upload 2_with_test_errors first, then 3_next_month")


if __name__ == "__main__":
    main()

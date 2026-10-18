"""Baseline data-quality profile.

Reads the RAN CSV files and measures their quality BEFORE any cleaning.
These "before" numbers are the baseline; at the end of the project the same
measurements are repeated "after" cleaning to show the improvement.

Usage (from the project folder):
    python -m quality.profile --data data
"""
import argparse
import csv
import json
import math
import re
from datetime import date, timedelta
from pathlib import Path

from data_generator import reference as ref

TABLES = ("sites", "sectors", "cells", "equipment", "controllers", "transmission")

# Mandatory fields per table (from docs/data_dictionary.md)
MANDATORY = {
    "sites": ["site_id", "site_name", "region", "latitude", "longitude", "site_type",
              "status", "num_sectors", "last_updated"],
    "sectors": ["sector_id", "site_id", "sector_number", "azimuth"],
    "cells": ["cell_id", "sector_id", "technology", "band", "status"],
    "equipment": ["equipment_id", "site_id", "equipment_type", "vendor", "model",
                  "serial_number", "supported_technologies", "status"],
    "controllers": ["controller_id", "controller_type", "region", "status"],
    "transmission": ["link_id", "site_id", "far_end_id", "medium", "capacity_mbps", "status"],
}
PRIMARY_KEY = {"sites": "site_id", "sectors": "sector_id", "cells": "cell_id",
               "equipment": "equipment_id", "controllers": "controller_id", "transmission": "link_id"}

SITE_ID_PATTERN = re.compile(r"^BH-(CAP|MUH|NOR|SOU)-\d{4}$")
DUPLICATE_DISTANCE_M = 100


def load(data_dir: Path) -> dict:
    tables = {}
    for name in TABLES:
        with (data_dir / f"{name}.csv").open(newline="", encoding="utf-8") as f:
            tables[name] = list(csv.DictReader(f))
    return tables


def distance_m(lat1, lon1, lat2, lon2) -> float:
    """Approximate distance in metres (accurate enough for short distances)."""
    dy = (lat2 - lat1) * 111_320
    dx = (lon2 - lon1) * 111_320 * math.cos(math.radians((lat1 + lat2) / 2))
    return math.hypot(dx, dy)


def normalise_name(name: str) -> str:
    """'Manama 047' and 'MANAMA-47' both become 'manama47'."""
    letters = "".join(ch for ch in name.lower() if ch.isalpha())
    digits = "".join(ch for ch in name if ch.isdigit()).lstrip("0")
    return letters + digits


def profile(tables: dict, as_of: date) -> dict:
    result = {"as_of": as_of.isoformat(), "records": {}, "completeness": {}, "issues": {}}

    # ---- Record counts and completeness of mandatory fields
    filled_total = cells_total = 0
    for name in TABLES:
        rows, fields = tables[name], MANDATORY[name]
        filled = sum(1 for row in rows for f in fields if row.get(f, "").strip() != "")
        total = len(rows) * len(fields)
        complete_rows = sum(1 for row in rows if all(row.get(f, "").strip() for f in fields))
        result["records"][name] = len(rows)
        result["completeness"][name] = {
            "field_completeness_pct": round(100 * filled / total, 2) if total else 100.0,
            "complete_records": complete_rows,
            "incomplete_records": len(rows) - complete_rows,
        }
        filled_total += filled
        cells_total += total
    result["completeness"]["overall_pct"] = round(100 * filled_total / cells_total, 2)

    sites, sectors, cells = tables["sites"], tables["sectors"], tables["cells"]
    site_ids = {s["site_id"] for s in sites}
    sector_ids = {s["sector_id"] for s in sectors}
    controller_type = {c["controller_id"]: c["controller_type"] for c in tables["controllers"]}
    issues = result["issues"]

    # ---- Uniqueness: duplicate primary keys
    issues["duplicate_ids"] = sum(
        len(tables[t]) - len({row[PRIMARY_KEY[t]] for row in tables[t]}) for t in TABLES)

    # ---- Uniqueness: probable duplicate sites (same normalised name, very close together)
    by_name = {}
    for s in sites:
        if s["site_name"] and s["latitude"] and s["longitude"]:
            by_name.setdefault(normalise_name(s["site_name"]), []).append(s)
    dup_pairs = 0
    for group in by_name.values():
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = group[i], group[j]
                if distance_m(float(a["latitude"]), float(a["longitude"]),
                              float(b["latitude"]), float(b["longitude"])) <= DUPLICATE_DISTANCE_M:
                    dup_pairs += 1
    issues["probable_duplicate_sites"] = dup_pairs

    # ---- Validity
    min_lat, max_lat, min_lon, max_lon = ref.BAHRAIN_BOX
    issues["coordinates_out_of_range"] = sum(
        1 for s in sites if s["latitude"] and s["longitude"]
        and not (min_lat <= float(s["latitude"]) <= max_lat and min_lon <= float(s["longitude"]) <= max_lon))
    issues["invalid_technology"] = sum(1 for c in cells if c["technology"] not in ref.BANDS)
    issues["invalid_band"] = sum(1 for c in cells
                                 if c["technology"] in ref.BANDS and c["band"] not in ref.BANDS[c["technology"]])

    # ---- Standardisation: site IDs that break the naming convention
    issues["site_id_naming_violations"] = sum(1 for s in sites if not SITE_ID_PATTERN.match(s["site_id"]))

    # ---- Consistency: technology vs controller, declared vs linked sectors
    mismatch = 0
    for c in cells:
        if c["technology"] not in ref.CONTROLLER_FOR_TECH:
            continue  # already counted as invalid technology
        needed = ref.CONTROLLER_FOR_TECH[c["technology"]]
        actual = controller_type.get(c["controller_id"]) if c["controller_id"] else None
        if (needed and actual != needed) or (not needed and c["controller_id"]):
            mismatch += 1
    issues["technology_controller_mismatch"] = mismatch

    linked = {}
    for s in sectors:
        linked[s["site_id"]] = linked.get(s["site_id"], 0) + 1
    issues["sector_count_mismatch"] = sum(
        1 for s in sites if s["num_sectors"] and int(s["num_sectors"]) != linked.get(s["site_id"], 0))

    # ---- Referential integrity: children pointing to parents that do not exist
    issues["orphan_sectors"] = sum(1 for s in sectors if s["site_id"] not in site_ids)
    issues["orphan_cells"] = sum(1 for c in cells if c["sector_id"] not in sector_ids)
    issues["orphan_equipment"] = sum(1 for e in tables["equipment"] if e["site_id"] not in site_ids)
    issues["orphan_transmission"] = sum(1 for t in tables["transmission"] if t["site_id"] not in site_ids)

    # ---- Currentness and status consistency
    stale_before = as_of - timedelta(days=ref.STALE_AFTER_DAYS)
    issues["stale_sites"] = sum(1 for s in sites
                                if s["last_updated"] and date.fromisoformat(s["last_updated"]) < stale_before)
    equipment_status = {}
    for e in tables["equipment"]:
        equipment_status.setdefault(e["site_id"], []).append(e["status"])
    issues["active_sites_with_all_equipment_decommissioned"] = sum(
        1 for s in sites if s["status"] == "Active" and equipment_status.get(s["site_id"])
        and all(st == "Decommissioned" for st in equipment_status[s["site_id"]]))

    issues["total"] = sum(v for k, v in issues.items() if k != "total")
    return result


def to_markdown(result: dict, label: str) -> str:
    lines = [f"# Baseline Data-Quality Profile", "",
             f"Dataset: {label} · Measured: {result['as_of']}", "",
             "## Records and completeness", "",
             "| Table | Records | Mandatory-field completeness | Incomplete records |",
             "|---|---:|---:|---:|"]
    for name in TABLES:
        c = result["completeness"][name]
        lines.append(f"| {name} | {result['records'][name]:,} | {c['field_completeness_pct']}% | {c['incomplete_records']:,} |")
    lines += ["", f"**Overall completeness:** {result['completeness']['overall_pct']}%", "",
              "## Issues found", "", "| Check | Count |", "|---|---:|"]
    for key, value in result["issues"].items():
        label_text = key.replace("_", " ").capitalize()
        lines.append(f"| {'**' + label_text + '**' if key == 'total' else label_text} | {value:,} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure baseline data quality of the RAN CSV files.")
    parser.add_argument("--data", default="data", help="folder with the CSV files (default: data)")
    parser.add_argument("--as-of", default=None, help="reference date YYYY-MM-DD (default: today)")
    args = parser.parse_args()

    data_dir = Path(args.data)
    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    result = profile(load(data_dir), as_of)

    (data_dir / "baseline.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    markdown = to_markdown(result, f"synthetic RAN dataset in '{data_dir}'")
    (data_dir / "baseline.md").write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Saved: {data_dir / 'baseline.json'} and {data_dir / 'baseline.md'}")


if __name__ == "__main__":
    main()

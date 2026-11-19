"""Copy a month's six CSV files and add three new, valid, invented sites to sites.csv.

For a demonstration (DC-60, TC-68): publishing the copy raises "Published sites" on Home by three.
The new sites are invented (synthetic): no real Batelco site, name or landlord.

Usage (from the project folder, Windows cmd):
    .venv\\Scripts\\python -m tools.add_new_sites <folder with the six CSV files> <new folder>
"""
import csv
import shutil
import sys
from datetime import date
from pathlib import Path

TABLES = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")

# Three invented sites: IDs in the naming convention (VR-08), inside Bahrain (VR-02), far apart (VR-07),
# Planned with one sector to come (num_sectors 1: the official data takes 1 to 4; VR-05 only warns until its
# sector is linked), every required field filled (VR-01).
NEW_SITES = [
    {"site_id": "BH-CAP-8901", "site_name": "Demo New Site 8901", "region": "Capital",
     "latitude": "26.2110", "longitude": "50.5860"},
    {"site_id": "BH-NOR-8902", "site_name": "Demo New Site 8902", "region": "Northern",
     "latitude": "26.1650", "longitude": "50.4520"},
    {"site_id": "BH-SOU-8903", "site_name": "Demo New Site 8903", "region": "Southern",
     "latitude": "26.0350", "longitude": "50.5480"},
]
COMMON = {"site_type": "Macro", "status": "Planned", "num_sectors": "1", "on_air_date": "",
          "last_updated": date.today().isoformat(), "access_info": "Key at the gate office",
          "landlord_name": "Demo landlord", "landlord_phone": "+973 0412 7781"}


def main(source: Path, target: Path) -> None:
    missing = [t for t in TABLES if not (source / f"{t}.csv").is_file()]
    if missing:
        sys.exit(f"Not found in {source}: {', '.join(t + '.csv' for t in missing)}")
    if target.exists():
        sys.exit(f"{target} exists already: choose a new folder name.")
    with open(source / "sites.csv", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        columns, ids = reader.fieldnames, {row["site_id"] for row in reader}
    clash = [s["site_id"] for s in NEW_SITES if s["site_id"] in ids]
    if clash:
        sys.exit(f"These IDs are in the file already: {', '.join(clash)}. Nothing was made.")
    target.mkdir(parents=True)
    for table in TABLES:
        shutil.copyfile(source / f"{table}.csv", target / f"{table}.csv")
    if not (target / "sites.csv").read_bytes().endswith(b"\n"):
        with open(target / "sites.csv", "a", newline="", encoding="utf-8") as handle:
            handle.write("\r\n")                                  # the last row ends before the new ones
    with open(target / "sites.csv", "a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        for site in NEW_SITES:
            writer.writerow({column: "" for column in columns} | COMMON | site)
    print(f"Copied the six files to {target} and added {len(NEW_SITES)} new sites: "
          + ", ".join(s["site_id"] for s in NEW_SITES))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))

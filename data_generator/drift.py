"""Make "next month's export": a copy of a dataset with suspicious changes injected on purpose.

The anomaly detectors compare an upload with the trusted (published) data. To
measure them, this tool takes the export that was published (for example
data/) and writes a new export in which some records were changed in ways that
are valid but suspicious, plus an answer key (anomaly_truth.csv) listing every
injected change and the detector that should find it.

Only records that carry no injected data-quality error (see ground_truth.csv)
are changed, so every changed record was really published, and each record
gets at most one anomaly, so the answer key is exact.

The output goes inside data/ (ignored by Git, mounted read-only into the API
container), so it can be loaded with: docker compose exec api python -m app.loader --data /data/next

Usage (from the project folder):
    python -m data_generator.drift                                  # data -> data/next
    python -m data_generator.drift --out data/mass --mass-change    # one bulk change instead
    python -m data_generator.drift --base data/demo --out data/demo/next --one-of-each   # demo dataset
"""
import argparse
import csv
import random
from datetime import date, timedelta
from pathlib import Path

from data_generator.generate import write_csv

TABLES = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")

# share of eligible records that receive each anomaly
DRIFT_RATES = {
    "X1_site_moved": 0.01,          # sites
    "X2_status_reversal": 0.01,     # sites (decommissioned sites brought back)
    "X3_serial_cloned": 0.005,      # equipment
    "X4_date_regression": 0.01,     # sites
    "X5_site_missing": 0.005,       # sites (removed with everything attached to them)
    "X6_capacity_jump": 0.01,       # transmission links
    "X7_azimuth_overlap": 0.01,     # sites with two or more sectors
}
# Normal changes that must NOT be flagged (they measure false alarms on everyday work)
BENIGN_RATES = {
    "B1_coordinate_correction": 0.02,   # sites: survey correction of 20-150 m (below the 200 m limit)
    "B2_go_live": 0.01,                 # sites: Planned -> Active (the normal life cycle)
    "B3_routine_update": 0.05,          # sites: last_updated moves forward
    "B4_capacity_upgrade": 0.02,        # links: next capacity step (less than tenfold)
    "B5_azimuth_tweak": 0.02,           # sectors: re-aimed by 1-5 degrees
}
NONE = "none"
DETECTOR_FOR = {"X1_site_moved": "AN-01", "X2_status_reversal": "AN-02", "X3_serial_cloned": "AN-03",
                "X4_date_regression": "AN-04", "X5_site_missing": "AN-05", "X6_capacity_jump": "AN-06",
                "X7_azimuth_overlap": "AN-07", "X8_mass_change": "AN-08", **{kind: NONE for kind in BENIGN_RATES}}
NEXT_CAPACITY = {"100": "300", "300": "1000", "1000": "2500", "2500": "10000"}
TRUTH_FIELDS = ["anomaly_type", "expected_detector", "table", "record_id", "site_id", "field",
                "original_value", "injected_value"]
MASS_CHANGE_SHARE = 0.15


def read_csv(path: Path) -> list:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def read_header(path: Path) -> list:
    with path.open(newline="", encoding="utf-8") as f:
        return next(csv.reader(f))


def read_dataset(folder: Path) -> dict:
    return {name: read_csv(folder / f"{name}.csv") for name in TABLES}


def touched_by_errors(folder: Path) -> set:
    """IDs named in the data-quality answer key (they may have been held back, so they are left alone)."""
    path = folder / "ground_truth.csv"
    ids = set()
    if path.exists():
        for row in read_csv(path):
            ids.update({row["record_id"], row["original_value"]})
    return ids


def eligible_sites(data: dict, excluded: set) -> list:
    """Site IDs with no injected error anywhere in the site, its sectors or its cells."""
    known_sectors = {s["sector_id"] for s in data["sectors"]}
    bad_sites = {c["sector_id"].rsplit("-S", 1)[0] for c in data["cells"]          # a cell ID starts with
                 if c["cell_id"] in excluded or c["sector_id"] not in known_sectors}  # its site ID
    counts = {}
    for site in data["sites"]:
        counts[site["site_id"]] = counts.get(site["site_id"], 0) + 1
    return [s["site_id"] for s in data["sites"]
            if s["site_id"] not in excluded and s["site_id"] not in bad_sites and counts[s["site_id"]] == 1
            and s["site_id"].startswith("BH-")]


def drift(data: dict, excluded: set, rng: random.Random, mass_change: bool = False, each: int | None = None) -> tuple:
    """Return (changed copy of the tables, answer key rows).

    With `each`, every anomaly and every normal change is made exactly that many times (the demo
    dataset). A missing site (X5) is then left out: AN-05 only applies to a full export, and in a
    lab that also holds the main dataset a small upload is a partial one, so nothing would be found.
    """
    data = {name: [dict(row) for row in rows] for name, rows in data.items()}
    truth = []
    sites = {s["site_id"]: s for s in data["sites"]}
    pool = eligible_sites(data, excluded)
    clean = set(pool)
    rng.shuffle(pool)

    def note(kind, table, record_id, site_id, fld, original, injected):
        truth.append({"anomaly_type": kind, "expected_detector": DETECTOR_FOR[kind], "table": table,
                      "record_id": record_id, "site_id": site_id or "", "field": fld,
                      "original_value": original, "injected_value": injected})

    def count(rate, total):
        return each if each is not None else round(rate * total)

    def take(k, condition=lambda site_id: True):
        chosen = [site_id for site_id in pool if condition(site_id)][:k]
        for site_id in chosen:
            pool.remove(site_id)
        return chosen

    if mass_change:
        # One planned-looking bulk change: many active sites decommissioned in a single upload
        chosen = take(round(MASS_CHANGE_SHARE * len(sites)) + 1, lambda i: sites[i]["status"] == "Active")
        for site_id in chosen:
            sites[site_id]["status"] = "Decommissioned"
        note("X8_mass_change", "batch", "batch", "", "status", "Active", f"Decommissioned x{len(chosen)}")
        return data, truth

    n_sites = len(data["sites"])

    # X1 - a mast "moves" 0.5 to 3 km (still a believable position)
    for site_id in take(count(DRIFT_RATES["X1_site_moved"], n_sites),
                        lambda i: sites[i]["latitude"] and sites[i]["longitude"]):
        site = sites[site_id]
        original = f'{site["latitude"]},{site["longitude"]}'
        km = rng.uniform(0.5, 3.0)
        site["latitude"] = f"{float(site['latitude']) + rng.choice([-1, 1]) * km / 111.0:.6f}"
        note("X1_site_moved", "sites", site_id, site_id, "latitude", original, site["latitude"])

    # X2 - a decommissioned site comes back to life
    for site_id in take(count(DRIFT_RATES["X2_status_reversal"], n_sites),
                        lambda i: sites[i]["status"] == "Decommissioned"):
        sites[site_id]["status"] = "Active"
        note("X2_status_reversal", "sites", site_id, site_id, "status", "Decommissioned", "Active")

    # X4 - an old version of the record is loaded again
    for site_id in take(count(DRIFT_RATES["X4_date_regression"], n_sites), lambda i: sites[i]["last_updated"]):
        site = sites[site_id]
        original = site["last_updated"]
        site["last_updated"] = (date.fromisoformat(original) - timedelta(days=rng.randint(30, 400))).isoformat()
        note("X4_date_regression", "sites", site_id, site_id, "last_updated", original, site["last_updated"])

    # X7 - two sectors of a site point (almost) the same way
    sectors_of = {}
    for sector in data["sectors"]:
        sectors_of.setdefault(sector["site_id"], []).append(sector)
    for site_id in take(count(DRIFT_RATES["X7_azimuth_overlap"], n_sites),
                        lambda i: len(sectors_of.get(i, [])) >= 2):
        first, second = sorted(sectors_of[site_id], key=lambda s: int(s["sector_number"]))[:2]
        original = second["azimuth"]
        second["azimuth"] = str((int(first["azimuth"]) + rng.randint(1, 10)) % 360)
        note("X7_azimuth_overlap", "sectors", second["sector_id"], site_id, "azimuth", original, second["azimuth"])

    # X5 - sites vanish from the export, with everything attached to them
    missing = set(take(0 if each is not None else round(DRIFT_RATES["X5_site_missing"] * n_sites)))
    for site_id in sorted(missing):
        note("X5_site_missing", "sites", site_id, site_id, "", "present", "missing")
    remaining_sectors = {s["sector_id"] for s in data["sectors"] if s["site_id"] not in missing}
    data["sites"] = [s for s in data["sites"] if s["site_id"] not in missing]
    data["sectors"] = [s for s in data["sectors"] if s["site_id"] not in missing]
    data["cells"] = [c for c in data["cells"] if c["sector_id"] in remaining_sectors]
    data["equipment"] = [e for e in data["equipment"] if e["site_id"] not in missing]
    data["transmission"] = [t for t in data["transmission"] if t["site_id"] not in missing]

    # Children of untouched eligible sites only (so each record has one anomaly at most)
    calm = set(pool)

    # X3 - a unit is recorded with another unit's serial number (other site)
    units = [e for e in data["equipment"] if e["site_id"] in calm and e["serial_number"]]
    rng.shuffle(units)
    k = count(DRIFT_RATES["X3_serial_cloned"], len(data["equipment"]))
    copies, sources = units[:k], units[k:]
    used_sites = set()
    for unit in copies:
        source = next((s for s in sources if s["site_id"] != unit["site_id"] and s["site_id"] not in used_sites), None)
        if source is None:
            break
        used_sites.update({unit["site_id"], source["site_id"]})
        sources.remove(source)
        unit["serial_number"] = source["serial_number"]
        note("X3_serial_cloned", "equipment", unit["equipment_id"], unit["site_id"], "serial_number",
             "(own serial)", f"serial of {source['equipment_id']}")

    # X6 - a link's capacity jumps tenfold or more
    links = [t for t in data["transmission"] if t["site_id"] in calm - used_sites]
    rng.shuffle(links)
    jumped = links[:count(DRIFT_RATES["X6_capacity_jump"], len(data["transmission"]))]
    for link in jumped:
        original = link["capacity_mbps"]
        link["capacity_mbps"] = "10000" if int(original) <= 1000 else "100"
        note("X6_capacity_jump", "transmission", link["link_id"], link["site_id"], "capacity_mbps",
             original, link["capacity_mbps"])

    # ---- normal, everyday changes on other records (none of them should be flagged)
    n_sites = len(data["sites"])
    for site_id in take(count(BENIGN_RATES["B1_coordinate_correction"], n_sites),
                        lambda i: sites[i]["latitude"] and sites[i]["longitude"]):
        site = sites[site_id]
        original = site["latitude"]
        site["latitude"] = f"{float(original) + rng.choice([-1, 1]) * rng.uniform(20, 150) / 111_000:.6f}"
        note("B1_coordinate_correction", "sites", site_id, site_id, "latitude", original, site["latitude"])

    for site_id in take(count(BENIGN_RATES["B2_go_live"], n_sites), lambda i: sites[i]["status"] == "Planned"):
        site = sites[site_id]
        site["status"], site["on_air_date"] = "Active", site["last_updated"]
        note("B2_go_live", "sites", site_id, site_id, "status", "Planned", "Active")

    newest = max((s["last_updated"] for s in data["sites"] if s["last_updated"]), default="")
    for site_id in take(count(BENIGN_RATES["B3_routine_update"], n_sites),
                        lambda i: sites[i]["last_updated"] and sites[i]["last_updated"] < newest):
        site = sites[site_id]
        original = site["last_updated"]
        later = date.fromisoformat(original) + timedelta(days=rng.randint(1, 60))
        site["last_updated"] = min(later, date.fromisoformat(newest)).isoformat()
        note("B3_routine_update", "sites", site_id, site_id, "last_updated", original, site["last_updated"])

    upgradable = [t for t in data["transmission"]
                  if t["site_id"] in clean and t not in jumped and t["capacity_mbps"] in NEXT_CAPACITY]
    rng.shuffle(upgradable)
    for link in upgradable[:count(BENIGN_RATES["B4_capacity_upgrade"], len(data["transmission"]))]:
        original = link["capacity_mbps"]
        link["capacity_mbps"] = NEXT_CAPACITY[original]
        note("B4_capacity_upgrade", "transmission", link["link_id"], link["site_id"], "capacity_mbps",
             original, link["capacity_mbps"])

    for site_id in take(count(BENIGN_RATES["B5_azimuth_tweak"], n_sites),
                        lambda i: len(sectors_of.get(i, [])) >= 2):
        sector = sectors_of[site_id][0]
        original = sector["azimuth"]
        sector["azimuth"] = str((int(original) + rng.choice([-1, 1]) * rng.randint(1, 5)) % 360)
        note("B5_azimuth_tweak", "sectors", sector["sector_id"], site_id, "azimuth", original, sector["azimuth"])
    return data, truth


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Make next month's export with anomalies and an answer key.")
    parser.add_argument("--base", default="data", help="the export that was published (default: data)")
    parser.add_argument("--out", default="data/next", help="output folder (default: data/next)")
    parser.add_argument("--seed", type=int, default=7, help="random seed (default 7)")
    parser.add_argument("--mass-change", action="store_true", help="one bulk change instead of single anomalies")
    parser.add_argument("--one-of-each", action="store_true",
                        help="exactly one anomaly and one normal change of each kind (for the demo dataset)")
    args = parser.parse_args(argv)

    base, out = Path(args.base), Path(args.out)
    if base.resolve() == out.resolve():
        raise SystemExit("--out must be a different folder from --base")
    # A seeded generator on purpose: the same seed must give the same synthetic export, not security
    # (Bandit B311 reviewed 5 Oct)
    rng = random.Random(args.seed)  # nosec B311
    data, truth = drift(read_dataset(base), touched_by_errors(base), rng, args.mass_change,
                        1 if args.one_of_each else None)
    out.mkdir(parents=True, exist_ok=True)
    for name in TABLES:
        write_csv(out / f"{name}.csv", data[name], read_header(base / f"{name}.csv"))
    write_csv(out / "anomaly_truth.csv", truth, TRUTH_FIELDS)
    anomalies = sum(1 for row in truth if row["expected_detector"] != NONE)
    print(f"Next export written to '{out}/': {anomalies} injected anomalies and {len(truth) - anomalies} "
          f"normal changes (see anomaly_truth.csv)")
    counts = {}
    for row in truth:
        counts[row["anomaly_type"]] = counts.get(row["anomaly_type"], 0) + 1
    for kind, count in sorted(counts.items()):
        print(f"  {kind:<22} {count:>4}  -> {DETECTOR_FOR[kind]}")


if __name__ == "__main__":
    main()

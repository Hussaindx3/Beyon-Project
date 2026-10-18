"""Synthetic RAN data generator.

Builds a realistic but fully invented RAN dataset (sites, sectors, cells,
equipment, controllers, transmission links), then injects known errors and
writes an "answer key" (ground_truth.csv) listing every injected error.
The answer key lets us measure exactly how many errors the system detects.

Usage (from the project folder):
    python -m data_generator.generate --sites 1000 --seed 42
    python -m data_generator.generate --demo --out data/demo     # small: one error of each type
"""
import argparse
import csv
import random
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from data_generator import reference as ref


@dataclass
class Dataset:
    controllers: list = field(default_factory=list)
    sites: list = field(default_factory=list)
    sectors: list = field(default_factory=list)
    cells: list = field(default_factory=list)
    equipment: list = field(default_factory=list)
    transmission: list = field(default_factory=list)
    ground_truth: list = field(default_factory=list)


def pick(rng: random.Random, weighted: dict):
    """Pick one key from a {value: weight} dictionary."""
    return rng.choices(list(weighted), weights=list(weighted.values()))[0]


# --------------------------------------------------------------------------- clean data

def build_clean(num_sites: int, rng: random.Random, as_of: date, first_number: int = 0) -> Dataset:
    """Build a dataset with no errors: every record follows the rules.

    first_number moves every number (sites, units, links) up, so a second dataset loaded into the
    same lab never shares an ID with the first one (the demo dataset starts after 7000).
    """
    ds = Dataset()

    # Controllers: one BSC (2G) and one RNC (3G) per region
    controller_for = {}  # (region_code, "BSC"/"RNC") -> controller_id
    for n, (code, (region, _, _)) in enumerate(ref.REGIONS.items(), start=1):
        for ctype in ("BSC", "RNC"):
            cid = f"{ctype}-{n:02d}"
            ds.controllers.append({"controller_id": cid, "controller_type": ctype,
                                   "region": region, "status": "Active"})
            controller_for[(code, ctype)] = cid

    counters = {code: first_number for code in ref.REGIONS}
    eq_counter, tx_counter = first_number * 100, first_number * 10

    for _ in range(num_sites):
        code = pick(rng, ref.REGION_WEIGHTS)
        counters[code] += 1
        region, towns, (lat0, lat1, lon0, lon1) = ref.REGIONS[code]
        number = counters[code]
        site_id = f"BH-{code}-{number:04d}"
        site_type = pick(rng, ref.SITE_TYPES)
        status = pick(rng, ref.SITE_STATUS)
        choices, weights = ref.SECTORS_BY_TYPE[site_type]
        num_sectors = rng.choices(choices, weights)[0]

        ds.sites.append({
            "site_id": site_id,
            "site_name": f"{rng.choice(towns)} {number:03d}",
            "region": region,
            "latitude": round(rng.uniform(lat0, lat1), 6),
            "longitude": round(rng.uniform(lon0, lon1), 6),
            "site_type": site_type,
            "status": status,
            "num_sectors": num_sectors,
            "on_air_date": "" if status == "Planned"
                           else (as_of - timedelta(days=rng.randint(200, 4000))).isoformat(),
            "last_updated": (as_of - timedelta(days=rng.randint(0, 540))).isoformat(),
        })

        # Technologies carried by this site (4G is always present)
        techs = [t for t, p in ref.TECH_PROBABILITY.items() if rng.random() < p]

        # Sectors and their cells
        for s in range(1, num_sectors + 1):
            sector_id = f"{site_id}-S{s}"
            azimuth = int((360 / num_sectors * (s - 1) + rng.randint(-15, 15)) % 360)
            ds.sectors.append({"sector_id": sector_id, "site_id": site_id,
                               "sector_number": s, "azimuth": azimuth})
            for tech in techs:
                bands = [rng.choice(ref.BANDS[tech])]
                if tech == "4G" and rng.random() < 0.4:          # some sectors carry two 4G bands
                    bands = rng.sample(ref.BANDS["4G"], 2)
                for band in bands:
                    ctype = ref.CONTROLLER_FOR_TECH[tech]
                    if status == "Decommissioned":
                        cell_status = "Decommissioned"
                    elif status == "Planned" or rng.random() < 0.03:
                        cell_status = "Locked"
                    else:
                        cell_status = "Active"
                    ds.cells.append({
                        "cell_id": f"{sector_id}-{tech}-{band}",
                        "sector_id": sector_id,
                        "technology": tech,
                        "band": band,
                        "controller_id": controller_for[(code, ctype)] if ctype else "",
                        "status": cell_status,
                    })

        # Equipment: one baseband unit, plus one radio unit and one antenna per sector
        vendor = rng.choice(ref.VENDORS)
        eq_status = {"Active": "Active", "Planned": "Spare", "Decommissioned": "Decommissioned"}[status]
        items = [("Baseband", "BB")] + [("Radio Unit", "RU")] * num_sectors + [("Antenna", "AN")] * num_sectors
        for eq_type, short in items:
            eq_counter += 1
            ds.equipment.append({
                "equipment_id": f"EQ-{eq_counter:06d}",
                "site_id": site_id,
                "equipment_type": eq_type,
                "vendor": vendor,
                "model": f"{vendor[-1]}{short}-{rng.randint(100, 999)}",
                "serial_number": f"SN{rng.randint(10**9, 10**10 - 1)}",
                "supported_technologies": "/".join(techs),
                "status": eq_status,
            })

        # Transmission: planned sites have no link yet; some macro sites have two
        if status != "Planned":
            links = 2 if site_type == "Macro" and rng.random() < 0.2 else 1
            for _ in range(links):
                tx_counter += 1
                ds.transmission.append({
                    "link_id": f"TX-{tx_counter:05d}",
                    "site_id": site_id,
                    "far_end_id": f"HUB-{code}-{rng.randint(1, 3):02d}",
                    "medium": pick(rng, ref.TX_MEDIUM),
                    "capacity_mbps": rng.choice([100, 300, 1000, 2500, 10000]),
                    "status": "Decommissioned" if status == "Decommissioned" else "Active",
                })
    return ds


# --------------------------------------------------------------------------- error injection

def inject_errors(ds: Dataset, rng: random.Random, as_of: date, each: int | None = None) -> None:
    """Inject known errors and record each one in ds.ground_truth.

    Each record receives at most one injected error, so the answer key is exact. With `each`,
    every error type is injected exactly that many times instead of at its configured rate.
    """

    def expected(rate, total):
        return each if each is not None else round(rate * total)

    def record(error_type, table, record_id, fld, original, injected, also_flagged_by=""):
        ds.ground_truth.append({
            "error_type": error_type,
            "expected_rule": ref.RULE_FOR_ERROR[error_type],
            "table": table,
            "record_id": record_id,
            "field": fld,
            "original_value": original,
            "injected_value": injected,
            "also_flagged_by": also_flagged_by,
        })

    # Separate pools so that no record gets two errors
    site_pool = list(range(len(ds.sites)))
    cell_pool = list(range(len(ds.cells)))
    rng.shuffle(site_pool)
    rng.shuffle(cell_pool)

    def take(pool, rows, k, condition=lambda row: True):
        chosen = [i for i in pool if condition(rows[i])][:k]
        for i in chosen:
            pool.remove(i)
        return chosen

    n_sites, n_cells = len(ds.sites), len(ds.cells)
    rates = ref.ERROR_RATES

    # E1 - missing mandatory field (mostly coordinates)
    for i in take(site_pool, ds.sites, expected(rates["E1_missing_field"], n_sites)):
        site = ds.sites[i]
        if rng.random() < 0.6:
            original = f'{site["latitude"]},{site["longitude"]}'
            site["latitude"] = site["longitude"] = ""
            record("E1_missing_field", "site", site["site_id"], "latitude,longitude", original, "")
        else:
            fld = rng.choice(["site_type", "region", "site_name"])
            original, site[fld] = site[fld], ""
            record("E1_missing_field", "site", site["site_id"], fld, original, "")

    # E2 - coordinates outside Bahrain
    for i in take(site_pool, ds.sites, expected(rates["E2_coords_out_of_range"], n_sites)):
        site = ds.sites[i]
        original = site["latitude"]
        site["latitude"] = round(rng.uniform(27.0, 28.5), 6)
        record("E2_coords_out_of_range", "site", site["site_id"], "latitude", original, site["latitude"])

    # E5 - declared sector count does not match the sectors linked to the site
    for i in take(site_pool, ds.sites, expected(rates["E5_sector_mismatch"], n_sites)):
        site = ds.sites[i]
        original = site["num_sectors"]
        site["num_sectors"] = original + 1 if original < 4 else original - 1
        record("E5_sector_mismatch", "site", site["site_id"], "num_sectors", original, site["num_sectors"])

    # E9 - active site whose equipment is all decommissioned
    for i in take(site_pool, ds.sites, expected(rates["E9_status_conflict"], n_sites),
                  lambda s: s["status"] == "Active"):
        site = ds.sites[i]
        for eq in ds.equipment:
            if eq["site_id"] == site["site_id"]:
                eq["status"] = "Decommissioned"
        record("E9_status_conflict", "site", site["site_id"], "equipment.status", "Active", "Decommissioned")

    # E10 - stale record (not updated for more than two years)
    for i in take(site_pool, ds.sites, expected(rates["E10_stale_record"], n_sites)):
        site = ds.sites[i]
        original = site["last_updated"]
        site["last_updated"] = (as_of - timedelta(days=rng.randint(ref.STALE_AFTER_DAYS + 1, 1500))).isoformat()
        record("E10_stale_record", "site", site["site_id"], "last_updated", original, site["last_updated"])

    # E7 - duplicate site: an extra record for an existing site under another ID and name
    dup_counters = {}
    # (only sites with coordinates: an imported sheet may already have a site without them)
    for i in take(site_pool, ds.sites, expected(rates["E7_duplicate_site"], n_sites),
                  lambda s: isinstance(s["latitude"], float) and isinstance(s["longitude"], float)):
        original = ds.sites[i]
        code = original["site_id"].split("-")[1]
        dup_counters[code] = dup_counters.get(code, 0) + 1
        duplicate = dict(original)
        duplicate["site_id"] = f"BH-{code}-{9000 + dup_counters[code]:04d}"
        town, number = original["site_name"].rsplit(" ", 1)
        duplicate["site_name"] = f"{town.upper()}-{int(number)}"
        duplicate["latitude"] = round(original["latitude"] + rng.uniform(-0.0003, 0.0003), 6)
        duplicate["longitude"] = round(original["longitude"] + rng.uniform(-0.0003, 0.0003), 6)
        ds.sites.append(duplicate)
        # The duplicate has no sectors of its own, so the sector-count rule may also flag it
        record("E7_duplicate_site", "site", duplicate["site_id"], "site_id",
               original["site_id"], duplicate["site_id"], also_flagged_by="VR-05")

    # E8 - site ID breaks the naming convention (child records are updated to match)
    for i in take(site_pool, ds.sites, expected(rates["E8_bad_naming"], n_sites)):
        site = ds.sites[i]
        old_id = site["site_id"]
        _, code, number = old_id.split("-")
        new_id = f"bh_{code.lower()}_{int(number)}"
        site["site_id"] = new_id
        for table in (ds.sectors, ds.equipment, ds.transmission):
            for row in table:
                if row["site_id"] == old_id:
                    row["site_id"] = new_id
        record("E8_bad_naming", "site", new_id, "site_id", old_id, new_id)

    # E3 - invalid value in a cell (unknown technology or wrong band)
    for i in take(cell_pool, ds.cells, expected(rates["E3_invalid_value"], n_cells)):
        cell = ds.cells[i]
        if rng.random() < 0.5:
            original, cell["technology"] = cell["technology"], "LTE4"
            record("E3_invalid_value", "cell", cell["cell_id"], "technology", original, "LTE4")
        else:
            original, cell["band"] = cell["band"], "700X"
            record("E3_invalid_value", "cell", cell["cell_id"], "band", original, "700X")

    # E4 - technology/controller mismatch
    rnc_ids = [c["controller_id"] for c in ds.controllers if c["controller_type"] == "RNC"]
    for i in take(cell_pool, ds.cells, expected(rates["E4_tech_controller"], n_cells)):
        cell = ds.cells[i]
        original = cell["controller_id"]
        if cell["technology"] in ("4G", "5G"):
            cell["controller_id"] = rng.choice(rnc_ids)      # 4G/5G must not have a controller
        else:
            cell["controller_id"] = ""                        # 2G/3G must have one
        record("E4_tech_controller", "cell", cell["cell_id"], "controller_id", original, cell["controller_id"])

    # E6 - orphan cell pointing to a sector that does not exist
    for i in take(cell_pool, ds.cells, expected(rates["E6_orphan_cell"], n_cells)):
        cell = ds.cells[i]
        original = cell["sector_id"]
        cell["sector_id"] = original.rsplit("-S", 1)[0] + "-S9"
        record("E6_orphan_cell", "cell", cell["cell_id"], "sector_id", original, cell["sector_id"])


# --------------------------------------------------------------------------- site access, landlord, 5G (5 Oct)

def add_site_details(ds: Dataset, rng: random.Random) -> None:
    """Fill the access and landlord fields of every site with invented values."""
    for number, site in enumerate(ds.sites, start=1):
        site["access_info"] = rng.choice(ref.ACCESS_NOTES)
        site["landlord_name"] = f"Landlord {number:04d}"
        site["landlord_phone"] = f"+973 0{rng.randint(0, 999):03d} {rng.randint(0, 9999):04d}"


def inject_detail_errors(ds: Dataset, rng: random.Random, each: int | None = None) -> None:
    """Missing or wrong details on sites that have no other injected error, and 5G cells left
    without a 4G anchor on their sector. One error per record, recorded in the answer key."""
    def record(error_type, table, record_id, fld, original, injected):
        ds.ground_truth.append({"error_type": error_type, "expected_rule": ref.RULE_FOR_ERROR[error_type],
                                "table": table, "record_id": record_id, "field": fld,
                                "original_value": original, "injected_value": injected, "also_flagged_by": ""})

    rates = ref.DETAIL_ERROR_RATES
    touched = {row["record_id"] for row in ds.ground_truth}
    sites = [s for s in ds.sites if s["site_id"] not in touched]
    rng.shuffle(sites)
    n = len(ds.sites)
    counts = [each if each is not None else round(rates[k] * n)
              for k in ("E11_missing_access", "E12_missing_landlord", "E13_bad_landlord_phone")]
    missing_access, missing_landlord, bad_phone = (sites[:counts[0]], sites[counts[0]:sum(counts[:2])],
                                                   sites[sum(counts[:2]):sum(counts)])
    for site in missing_access:
        site["access_info"] = ""
        record("E11_missing_access", "site", site["site_id"], "access_info", "(filled)", "")
    for site in missing_landlord:
        fld = rng.choice(["landlord_name", "landlord_phone"])
        site[fld] = ""
        record("E12_missing_landlord", "site", site["site_id"], fld, "(filled)", "")
    for site in bad_phone:
        site["landlord_phone"] = f"0{rng.randint(10**6, 10**7 - 1)}"            # no country code, no spaces
        record("E13_bad_landlord_phone", "site", site["site_id"], "landlord_phone", "(valid)", "(wrong format)")

    # E14: on a few sectors carrying 5G, remove the 4G cells the 5G cell is anchored to (NSA)
    flagged_cells = {row["record_id"] for row in ds.ground_truth}
    by_sector = {}
    for cell in ds.cells:
        by_sector.setdefault(cell["sector_id"], []).append(cell)
    candidates = [cells for sector, cells in sorted(by_sector.items())
                  if sector.rsplit("-S", 1)[0] not in touched
                  and any(c["technology"] == "5G" for c in cells)
                  and not any(c["cell_id"] in flagged_cells for c in cells)]
    rng.shuffle(candidates)
    count = each if each is not None else round(rates["E14_5g_without_anchor"]
                                                 * sum(1 for c in ds.cells if c["technology"] == "5G"))
    removed = set()
    for cells in candidates[:count]:
        anchor = [c for c in cells if c["technology"] == "4G"]
        removed.update(c["cell_id"] for c in anchor)
        for cell in cells:
            if cell["technology"] == "5G":
                record("E14_5g_without_anchor", "cell", cell["cell_id"], "technology",
                       f"{len(anchor)} 4G cell(s) on the sector", "none")
    ds.cells[:] = [c for c in ds.cells if c["cell_id"] not in removed]
    note_anchor_side_effects(ds)


def note_anchor_side_effects(ds: Dataset) -> None:
    """An older error (E3 turned a 4G cell into "LTE4", E6 moved a 4G cell to another sector) can
    leave a 5G cell on that sector without its anchor, so VR-14 rightly flags the 5G cell too. The
    answer key records this as a side effect of that error ("side_effects": rule:record), so the
    evaluation does not count it as a false alarm."""
    valid_4g = {c["sector_id"] for c in ds.cells if c["technology"] == "4G"}
    has_error = {row["record_id"] for row in ds.ground_truth}
    orphaned = {}                                                      # sector -> 5G cells without anchor
    for cell in ds.cells:
        if cell["technology"] == "5G" and cell["sector_id"] not in valid_4g and cell["cell_id"] not in has_error:
            orphaned.setdefault(cell["sector_id"], []).append(cell["cell_id"])
    cell_sector = {c["cell_id"]: c["sector_id"] for c in ds.cells}
    for row in ds.ground_truth:
        row.setdefault("side_effects", "")
        if row["error_type"] == "E6_orphan_cell" and "-5G-" in row["record_id"] \
                and cell_sector.get(row["record_id"]) not in valid_4g:
            # a 5G cell moved to a sector that does not exist has no anchor there either
            row["also_flagged_by"] = ",".join(filter(None, [row["also_flagged_by"], "VR-14"]))
        if row["error_type"] not in ("E3_invalid_value", "E6_orphan_cell") or "-4G-" not in row["record_id"]:
            continue
        sector = row["record_id"].split("-4G-", 1)[0]                   # the cell's original sector
        if sector in orphaned:
            row["side_effects"] = ";".join(f"VR-14:{cell}" for cell in orphaned.pop(sector))


# --------------------------------------------------------------------------- output

def generate(num_sites=1000, seed=42, as_of=None, with_errors=True, demo=False) -> Dataset:
    """demo=True: exactly one error of each type and IDs after 7000 (a small dataset to learn the tools)."""
    each = 1 if demo else None
    seed = seed + ref.DEMO_SEED_OFFSET if demo else seed
    # A seeded generator on purpose: the same seed gives the same synthetic dataset, not security
    # (Bandit B311 reviewed 5 Oct)
    rng = random.Random(seed)  # nosec B311
    as_of = as_of or date.today()
    ds = build_clean(num_sites, rng, as_of, ref.DEMO_FIRST_NUMBER if demo else 0)
    if with_errors:
        inject_errors(ds, rng, as_of, each)
    # The site details have their own seeded stream, so the fields above stay exactly as before
    # (Bandit B311 reviewed 5 Oct)
    details = random.Random(seed + ref.DETAIL_SEED_OFFSET)  # nosec B311
    add_site_details(ds, details)
    if with_errors:
        inject_detail_errors(ds, details, each)
    return ds


def write_csv(path: Path, rows: list, fieldnames: list = None) -> None:
    fieldnames = fieldnames or (list(rows[0]) if rows else [])
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


GROUND_TRUTH_FIELDS = ["error_type", "expected_rule", "table", "record_id", "field",
                       "original_value", "injected_value", "also_flagged_by", "side_effects"]


def save(ds: Dataset, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("controllers", "sites", "sectors", "cells", "equipment", "transmission"):
        write_csv(out_dir / f"{name}.csv", getattr(ds, name))
    write_csv(out_dir / "ground_truth.csv", ds.ground_truth, GROUND_TRUTH_FIELDS)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a synthetic RAN dataset.")
    parser.add_argument("--sites", type=int, default=None,
                        help=f"number of sites (default 1000, or {ref.DEMO_SITES} with --demo)")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    parser.add_argument("--out", default="data", help="output folder (default: data)")
    parser.add_argument("--as-of", default=None, help="reference date YYYY-MM-DD (default: today)")
    parser.add_argument("--clean", action="store_true", help="do not inject any errors")
    parser.add_argument("--demo", action="store_true",
                        help="a small dataset to learn the tools: one error of each type, IDs after 7000")
    args = parser.parse_args()

    as_of = date.fromisoformat(args.as_of) if args.as_of else None
    sites = args.sites or (ref.DEMO_SITES if args.demo else 1000)
    ds = generate(sites, args.seed, as_of, with_errors=not args.clean, demo=args.demo)
    save(ds, Path(args.out))

    print(f"Synthetic RAN dataset written to '{args.out}/'")
    for name in ("controllers", "sites", "sectors", "cells", "equipment", "transmission"):
        print(f"  {name:<13} {len(getattr(ds, name)):>7,} records")
    print(f"  injected errors {len(ds.ground_truth):>5,} (see ground_truth.csv)")
    counts = {}
    for row in ds.ground_truth:
        counts[row["error_type"]] = counts.get(row["error_type"], 0) + 1
    for error_type in {**ref.ERROR_RATES, **ref.DETAIL_ERROR_RATES}:   # E1-E10, then the site details E11-E14
        if error_type in counts:
            print(f"    {error_type:<24} {counts[error_type]:>5}")


if __name__ == "__main__":
    main()

"""The quality score of a validation run: one number out of 100, built from the rule catalogue's quality dimensions
(ISO/IEC 25012), the same way as the sheet check's score (quality/analysis.py): a weighted mean of parts, a grade,
and never "Good" while a High issue is left.

A dimension's part is the share of the upload's records that have no issue of that dimension. A record is one row
of one of the six tables; an issue without a record (a whole-upload issue) counts as one record. So the score says
how much of the data is clean, not how many rules fired: one site with ten issues lowers it less than ten sites
with one issue each.
"""
import math
from collections import defaultdict

# How much each dimension counts; the weights add up to 1. Completeness and validity first: a missing or impossible
# value makes the record unusable. Standardisation last: a value written the wrong way is still understood.
WEIGHTS = {"Completeness": 0.20, "Validity": 0.20, "Consistency": 0.15, "Uniqueness": 0.15,
           "Referential integrity": 0.15, "Currentness": 0.10, "Standardisation": 0.05}
GOOD, FAIR = 90.0, 75.0
REGIONS = ("Capital", "Muharraq", "Northern", "Southern")
NO_REGION = "Other or missing"           # a region the upload wrote wrongly, or a record that cannot be placed


def grade(score: float, high: int) -> tuple[str, bool]:
    """Good, Fair or Poor; a run with a High issue is never Good (capped at Fair)."""
    word = "Good" if score >= GOOD else "Fair" if score >= FAIR else "Poor"
    return ("Fair", True) if word == "Good" and high else (word, False)


def floor_to(value: float, decimals: int, perfect: bool) -> float:
    """A share or a score shown without rounding up: only a perfect one reads 100. Rounding made a run with
    issues read "100.0" beside the grade Fair (99.96 rounded up); now it reads 99.9 (28 Oct, before the UAT)."""
    if perfect:
        return 100.0
    step = 10 ** decimals
    return min(math.floor(value * step + 1e-6) / step, 100 - 1 / step)


def clean_pct(affected: int, total: int) -> float:
    if not total:
        return 100.0
    affected = min(affected, total)
    return floor_to(100.0 * (1 - affected / total), 2, perfect=affected == 0)


def run_score(records: int, issues: list) -> dict:
    """issues: (table, record_id, dimension, severity) of one run. Returns the score, grade and each part."""
    affected = defaultdict(set)
    for table, record_id, dimension, _ in issues:
        affected[dimension].add((table, record_id))
    parts = [{"name": name, "weight": weight, "value": clean_pct(len(affected[name]), records),
              "records_affected": len(affected[name]),
              "issues": sum(1 for _, _, d, _ in issues if d == name)} for name, weight in WEIGHTS.items()]
    score = floor_to(sum(p["value"] * p["weight"] for p in parts), 1, perfect=not issues)
    high = sum(1 for *_, severity in issues if severity == "High")
    word, capped = grade(score, high)
    every = set().union(*affected.values()) if affected else set()
    return {"score": score, "grade": word, "capped": capped, "high": high, "parts": parts,
            "records_affected": len(every), "clean_pct": clean_pct(len(every), records)}


def site_of(table: str, record_id: str, links: dict) -> str | None:
    """The site a record belongs to, through the upload's own links (cells -> sectors -> sites)."""
    if table == "sites":
        return record_id
    if table == "cells":
        return links["sectors"].get(links["cells"].get(record_id))
    return links.get(table, {}).get(record_id)        # sectors, equipment, transmission: their site_id


def by_region(issues: list, links: dict, site_regions: dict, controller_regions: dict) -> list:
    """Issues and sites with an issue in each region. links: the upload's record -> parent IDs; site_regions:
    site -> region as uploaded; controller_regions: controller -> region (controllers belong to no site)."""
    sites_total = defaultdict(int)
    for region in site_regions.values():
        sites_total[region if region in REGIONS else NO_REGION] += 1
    counts = {r: {"issues": 0, "high": 0, "sites": set()} for r in (*REGIONS, NO_REGION)}
    for table, record_id, _, severity in issues:
        site = site_of(table, record_id, links)
        region = controller_regions.get(record_id) if table == "controllers" else site_regions.get(site)
        entry = counts[region if region in REGIONS else NO_REGION]
        entry["issues"] += 1
        entry["high"] += severity == "High"
        if site in site_regions:
            entry["sites"].add(site)
    return [{"region": r, "sites": sites_total[r], "sites_affected": len(c["sites"]), "issues": c["issues"],
             "high": c["high"], "clean_pct": clean_pct(len(c["sites"]), sites_total[r])}
            for r, c in counts.items() if r in REGIONS or c["issues"] or sites_total[r]]

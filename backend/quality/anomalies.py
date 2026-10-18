"""Anomaly detection: suspicious differences between an upload and the trusted data (W6).

Validation rules find records that are wrong on their own. The detectors here
compare an upload (a "batch") with the trusted records in core and find
records that are valid but suspicious: a mast that moved, a site that came
back from decommissioning, a serial number on two units, an old file loaded
again, sites that vanished, a capacity that jumped tenfold, sectors pointing
the same way, or a mass change. Each finding has a score; a site's risk is the
sum of the scores of its findings, at most 100.

The detectors and their settings come from a versioned catalogue
(quality/anomaly_catalogue.yaml), checked strictly before use, exactly like
the validation rules: an unknown detector or setting makes the engine refuse
to run, and the SHA-256 fingerprint is stored with every run.

Tables are lists of dictionaries with text values (as in staging); the trusted
side may also hold numbers and dates, so every value is normalised before it is
compared. Messages never contain coordinates or serial numbers.
"""
import hashlib
import math
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from quality.engine import PRIMARY_KEY, CatalogueError

DEFAULT_ANOMALY_CATALOGUE = Path(__file__).with_name("anomaly_catalogue.yaml")
BATCH = "batch"                          # record_id of a finding about the whole upload


@dataclass(frozen=True)
class Anomaly:
    detector_id: str
    detector_name: str
    score: int
    table: str
    record_id: str
    site_id: str | None
    message: str
    related_id: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- catalogue

class Detector(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^AN-\d{2}$")
    name: str = Field(min_length=3, max_length=60)
    kind: str
    score: int = Field(ge=1, le=100)
    enabled: bool = True
    action: str = Field(min_length=10, max_length=300)
    params: dict = {}

    @field_validator("kind")
    @classmethod
    def known_kind(cls, value: str) -> str:
        if value not in DETECTORS:
            raise ValueError(f"unknown detector kind '{value}'")
        return value


class RiskLevels(BaseModel):
    model_config = ConfigDict(extra="forbid")
    high: int = Field(ge=1, le=100)
    medium: int = Field(ge=1, le=100)


class AnomalyCatalogue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    updated: date
    risk_levels: RiskLevels
    detectors: list[Detector] = Field(min_length=1)
    sha256: str = ""

    @field_validator("detectors")
    @classmethod
    def unique_ids(cls, detectors: list) -> list:
        ids = [d.id for d in detectors]
        if len(ids) != len(set(ids)):
            raise ValueError("detector ids must be unique")
        return detectors

    def level(self, risk: int) -> Literal["High", "Medium", "Low"]:
        if risk >= self.risk_levels.high:
            return "High"
        return "Medium" if risk >= self.risk_levels.medium else "Low"


def load_anomaly_catalogue(path: Path = DEFAULT_ANOMALY_CATALOGUE) -> AnomalyCatalogue:
    """Read and strictly check the catalogue. Raises CatalogueError on any problem."""
    try:
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw)                       # never yaml.load: no Python objects
    except (OSError, yaml.YAMLError) as error:
        raise CatalogueError(f"cannot read anomaly catalogue: {error}") from None
    if not isinstance(data, dict):
        raise CatalogueError("anomaly catalogue must be a mapping")
    data.pop("sha256", None)
    try:
        catalogue = AnomalyCatalogue(**data)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "catalogue"
        raise CatalogueError(f"invalid anomaly catalogue at {where}: {first['msg']}") from None
    if catalogue.risk_levels.medium >= catalogue.risk_levels.high:
        raise CatalogueError("risk_levels: medium must be lower than high")
    for detector in catalogue.detectors:
        needed, allowed = PARAMS[detector.kind]
        given = set(detector.params)
        if needed - given:
            raise CatalogueError(f"{detector.id}: missing settings {sorted(needed - given)}")
        if given - allowed:
            raise CatalogueError(f"{detector.id}: unknown settings {sorted(given - allowed)}")
    catalogue.sha256 = hashlib.sha256(raw).hexdigest()
    return catalogue


# --------------------------------------------------------------------------- helpers

def _text(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _float(value) -> float | None:
    try:
        number = float(str(value))
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _date(value) -> date | None:
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip())
    except (TypeError, ValueError):
        return None


def _by_id(rows: list, table: str) -> dict:
    """Rows keyed by their ID (the first copy wins; duplicates are a validation matter)."""
    key, found = PRIMARY_KEY[table], {}
    for row in rows:
        record_id = _text(row.get(key))
        if record_id and record_id not in found:
            found[record_id] = row
    return found


def distance_m(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in metres (haversine)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6_371_000 * math.asin(math.sqrt(a))


def _moved(new: dict, old: dict) -> float | None:
    coords = [_float(new.get("latitude")), _float(new.get("longitude")),
              _float(old.get("latitude")), _float(old.get("longitude"))]
    if None in coords:
        return None
    return distance_m(coords[2], coords[3], coords[0], coords[1])


# --------------------------------------------------------------------------- detectors

def site_moved(det, batch, trusted, found):
    old_sites = _by_id(trusted.get("sites", []), "sites")
    for site_id, new in _by_id(batch.get("sites", []), "sites").items():
        old = old_sites.get(site_id)
        moved = _moved(new, old) if old else None
        if moved is not None and moved >= det.params["min_distance_m"]:
            found(det, "sites", site_id, site_id, f"Site is {moved:,.0f} m away from its trusted position")


def status_reversal(det, batch, trusted, found):
    forbidden = {tuple(pair) for pair in det.params["forbidden"]}
    old_sites = _by_id(trusted.get("sites", []), "sites")
    for site_id, new in _by_id(batch.get("sites", []), "sites").items():
        old = old_sites.get(site_id)
        change = (_text(old.get("status")), _text(new.get("status"))) if old else None
        if change in forbidden:
            found(det, "sites", site_id, site_id, f"Status went from {change[0]} to {change[1]}")


def serial_reused(det, batch, trusted, found):
    """A serial number on two different units. Serials are encrypted at rest, so the database cannot
    check their uniqueness; this detector does it on the decrypted values (never shown)."""
    old_units = _by_id(trusted.get("equipment", []), "equipment")
    new_units = _by_id(batch.get("equipment", []), "equipment")
    holders = defaultdict(list)                         # serial -> [(equipment_id, row, suspect)]
    for unit_id, row in {**old_units, **new_units}.items():
        serial = _text(row.get("serial_number"))
        if serial:
            old = old_units.get(unit_id)
            changed = unit_id in new_units and (old is None or _text(old.get("serial_number")) != serial)
            holders[serial].append((unit_id, row, changed))
    for units in holders.values():
        if len(units) < 2:
            continue
        units.sort(key=lambda u: u[0])
        suspects = [u for u in units if u[2] and u[0] in new_units] or units[1:]
        for unit_id, row, _ in suspects:
            if unit_id not in new_units:
                continue
            other = next(u[0] for u in units if u[0] != unit_id)
            found(det, "equipment", unit_id, _text(row.get("site_id")),
                  f"Serial number is also recorded on {other}", related_id=other)


def date_regression(det, batch, trusted, found):
    old_sites = _by_id(trusted.get("sites", []), "sites")
    for site_id, new in _by_id(batch.get("sites", []), "sites").items():
        old = old_sites.get(site_id)
        new_date, old_date = _date(new.get("last_updated")), _date(old.get("last_updated")) if old else None
        if new_date and old_date and (old_date - new_date).days >= det.params["min_days"]:
            found(det, "sites", site_id, site_id,
                  f"Record is {(old_date - new_date).days} days older than the trusted version")


def records_missing(det, batch, trusted, found):
    old_sites, new_sites = _by_id(trusted.get("sites", []), "sites"), _by_id(batch.get("sites", []), "sites")
    if not old_sites or len(new_sites) < det.params["full_export_min_share"] * len(old_sites):
        return                                          # a partial upload: absence means nothing
    for site_id in sorted(old_sites.keys() - new_sites.keys()):
        found(det, "sites", site_id, site_id, "Site is in the trusted data but missing from this upload")


def capacity_jump(det, batch, trusted, found):
    old_links = _by_id(trusted.get("transmission", []), "transmission")
    for link_id, new in _by_id(batch.get("transmission", []), "transmission").items():
        old = old_links.get(link_id)
        values = (_float(new.get("capacity_mbps")), _float(old.get("capacity_mbps")) if old else None)
        if None in values or min(values) <= 0:
            continue
        ratio = max(values) / min(values)
        if ratio >= det.params["min_ratio"]:
            direction = "up" if values[0] > values[1] else "down"
            found(det, "transmission", link_id, _text(new.get("site_id")),
                  f"Capacity changed {ratio:.0f}-fold ({direction}) since the trusted record")


def azimuth_overlap(det, batch, trusted, found):
    by_site = defaultdict(list)
    for sector_id, row in _by_id(batch.get("sectors", []), "sectors").items():
        azimuth = _float(row.get("azimuth"))
        if azimuth is not None and _text(row.get("site_id")):
            by_site[_text(row["site_id"])].append((sector_id, azimuth))
    for site_id, sectors in by_site.items():
        sectors.sort()
        flagged = set()
        for i, (first_id, first) in enumerate(sectors):
            for second_id, second in sectors[i + 1:]:
                gap = abs(first - second) % 360
                gap = min(gap, 360 - gap)
                if gap < det.params["min_separation_deg"] and second_id not in flagged:
                    flagged.add(second_id)
                    found(det, "sectors", second_id, site_id,
                          f"Sector points within {gap:.0f} degrees of {first_id}", related_id=first_id)


def mass_change(det, batch, trusted, found):
    old_sites, new_sites = _by_id(trusted.get("sites", []), "sites"), _by_id(batch.get("sites", []), "sites")
    common = old_sites.keys() & new_sites.keys()
    if not common:
        return
    fields = det.params["fields"]

    def changed(site_id) -> bool:
        new, old = new_sites[site_id], old_sites[site_id]
        for name in fields:
            if name in ("latitude", "longitude"):
                a, b = _float(new.get(name)), _float(old.get(name))
                if (a is None) != (b is None) or (a is not None and abs(a - b) > 1e-6):
                    return True
            elif name == "num_sectors":
                if _float(new.get(name)) != _float(old.get(name)):
                    return True
            elif _text(new.get(name)) != _text(old.get(name)):
                return True
        return False

    share = sum(1 for site_id in common if changed(site_id)) / len(common)
    if share > det.params["max_changed_share"]:
        found(det, BATCH, BATCH, None,
              f"{share:.0%} of the trusted sites changed key fields in one upload "
              f"(more than {det.params['max_changed_share']:.0%})")


DETECTORS = {"site_moved": site_moved, "status_reversal": status_reversal, "serial_reused": serial_reused,
             "date_regression": date_regression, "records_missing": records_missing,
             "capacity_jump": capacity_jump, "azimuth_overlap": azimuth_overlap, "mass_change": mass_change}

# kind -> (required settings, allowed settings)
PARAMS = {
    "site_moved": ({"min_distance_m"},) * 2,
    "status_reversal": ({"forbidden"},) * 2,
    "serial_reused": (set(), set()),
    "date_regression": ({"min_days"},) * 2,
    "records_missing": ({"full_export_min_share"},) * 2,
    "capacity_jump": ({"min_ratio"},) * 2,
    "azimuth_overlap": ({"min_separation_deg"},) * 2,
    "mass_change": ({"max_changed_share", "fields"},) * 2,
}


# --------------------------------------------------------------------------- running and scoring

def detect(batch: dict, trusted: dict, catalogue: AnomalyCatalogue) -> list:
    """Run every enabled detector. batch and trusted: {table: [row, ...]}."""
    findings = []

    def found(det, table, record_id, site_id, message, related_id=""):
        findings.append(Anomaly(det.id, det.name, det.score, table, record_id, site_id, message, related_id))

    for det in catalogue.detectors:
        if det.enabled:
            DETECTORS[det.kind](det, batch, trusted, found)
    return findings


def site_risks(findings: list, catalogue: AnomalyCatalogue) -> list:
    """[{site_id, risk, level, findings, detectors}] for every site with a finding, highest risk first.

    `findings` may be Anomaly objects or dicts with the same fields (plus an optional status:
    false positives do not count)."""
    totals = defaultdict(lambda: {"risk": 0, "findings": 0, "detectors": set()})
    for item in findings:
        get = item.get if isinstance(item, dict) else lambda name, default=None, i=item: getattr(i, name, default)
        site_id = get("site_id")
        if not site_id or get("status", "open") == "false_positive":
            continue
        entry = totals[site_id]
        entry["risk"] += get("score")
        entry["findings"] += 1
        entry["detectors"].add(get("detector_id"))
    result = []
    for site_id, entry in totals.items():
        risk = min(100, entry["risk"])
        result.append({"site_id": site_id, "risk": risk, "level": catalogue.level(risk),
                       "findings": entry["findings"], "detectors": sorted(entry["detectors"])})
    return sorted(result, key=lambda r: (-r["risk"], r["site_id"]))

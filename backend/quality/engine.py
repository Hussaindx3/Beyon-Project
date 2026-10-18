"""Validation rule engine (FR-02, FR-03, NFR-03, NFR-04).

The rules and their settings come from a versioned catalogue file
(quality/rule_catalogue.yaml). This module only provides the built-in *checks*
that the catalogue can use. The engine reads the dataset as tables of rows
(dictionaries), so the same code validates CSV files and database batches.

Every finding is an Issue that names the rule, its severity, the record, a
plain-language message and a suggested action.

Security notes:
* the catalogue is read with yaml.safe_load, which cannot create Python objects
  (a malicious YAML file cannot run code; CWE-502);
* the catalogue is strictly checked before use; an unknown check, setting or
  field makes the engine refuse to run (fail closed), so a typo cannot silently
  switch a rule off;
* the SHA-256 fingerprint of the catalogue is recorded with every run, so it is
  always known exactly which rules produced a result.
"""
import hashlib
import math
import re
from dataclasses import asdict, dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

DEFAULT_CATALOGUE = Path(__file__).with_name("rule_catalogue.yaml")

PRIMARY_KEY = {"sites": "site_id", "sectors": "sector_id", "cells": "cell_id",
               "equipment": "equipment_id", "controllers": "controller_id", "transmission": "link_id"}


class CatalogueError(ValueError):
    """The rule catalogue is missing, unreadable or invalid."""


@dataclass(frozen=True)
class Issue:
    rule_id: str
    rule_name: str
    dimension: str
    severity: str
    table: str
    record_id: str
    field: str
    message: str
    action: str
    related_id: str = ""        # e.g. the other record of a probable duplicate

    def as_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- catalogue

class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^VR-\d{2}$")
    name: str = Field(min_length=3, max_length=80)
    dimension: Literal["Completeness", "Validity", "Consistency", "Uniqueness",
                       "Referential integrity", "Currentness", "Standardisation"]
    severity: Literal["High", "Medium", "Low"]
    check: str
    enabled: bool = True
    blocks_publication: bool          # required: every rule must say whether it stops publication
    action: str = Field(min_length=10, max_length=300)
    params: dict = {}

    @field_validator("check")
    @classmethod
    def known_check(cls, value: str) -> str:
        if value not in CHECKS:
            raise ValueError(f"unknown check '{value}'")
        return value


class Catalogue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    updated: date
    rules: list[Rule] = Field(min_length=1)
    sha256: str = ""            # filled in by load_catalogue, not written in the file

    @field_validator("rules")
    @classmethod
    def unique_ids(cls, rules: list) -> list:
        ids = [rule.id for rule in rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return rules


def load_catalogue(path: Path = DEFAULT_CATALOGUE) -> Catalogue:
    """Read and strictly check the catalogue. Raises CatalogueError on any problem."""
    try:
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw)                       # never yaml.load: no Python objects
    except (OSError, yaml.YAMLError) as error:
        raise CatalogueError(f"cannot read rule catalogue: {error}") from None
    if not isinstance(data, dict):
        raise CatalogueError("rule catalogue must be a mapping")
    data.pop("sha256", None)
    try:
        catalogue = Catalogue(**data)
    except ValidationError as error:
        first = error.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "catalogue"
        raise CatalogueError(f"invalid rule catalogue at {where}: {first['msg']}") from None
    for rule in catalogue.rules:
        missing = REQUIRED_PARAMS[rule.check] - set(rule.params)
        if missing:
            raise CatalogueError(f"{rule.id}: missing settings {sorted(missing)}")
    catalogue.sha256 = hashlib.sha256(raw).hexdigest()
    return catalogue


# --------------------------------------------------------------------------- helpers

def blank(value) -> bool:
    """None, empty or whitespace-only counts as missing (CSV gives '', the database gives None)."""
    return value is None or str(value).strip() == ""


def record_id(table: str, row: dict, index: int) -> str:
    key = row.get(PRIMARY_KEY.get(table, ""))
    return str(key) if not blank(key) else f"(row {index + 1})"


def as_float(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def as_int(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if math.isfinite(number) and number == int(number) else None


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


# --------------------------------------------------------------------------- checks
# Each check yields (table, record_id, field, message, related_id).

def check_required_fields(tables, p, as_of):
    for table, fields in p["fields"].items():
        for i, row in enumerate(tables.get(table, [])):
            missing = [f for f in fields if blank(row.get(f))]
            if missing:
                yield table, record_id(table, row, i), ",".join(missing), \
                    f"Missing mandatory field(s): {', '.join(missing)}.", ""


def check_bounding_box(tables, p, as_of):
    table = p["table"]
    for i, row in enumerate(tables.get(table, [])):
        lat_raw, lon_raw = row.get(p["latitude"]), row.get(p["longitude"])
        if blank(lat_raw) or blank(lon_raw):
            continue                                        # reported by VR-01
        lat, lon = as_float(lat_raw), as_float(lon_raw)
        rid = record_id(table, row, i)
        if lat is None or lon is None:
            yield table, rid, f"{p['latitude']},{p['longitude']}", "Coordinates are not valid numbers.", ""
        elif not (p["min_latitude"] <= lat <= p["max_latitude"] and p["min_longitude"] <= lon <= p["max_longitude"]):
            yield table, rid, f"{p['latitude']},{p['longitude']}", \
                f"Coordinates (about {lat:.2f}, {lon:.2f}) are outside the national boundary.", ""  # 2 decimals: no precise location in reports


def check_allowed_values(tables, p, as_of):
    table, fld = p["table"], p["field"]
    allowed = set(p["allowed"])
    dependent, by_value = p.get("dependent_field"), p.get("allowed_by_value", {})
    for i, row in enumerate(tables.get(table, [])):
        value = row.get(fld)
        if blank(value):
            continue
        rid = record_id(table, row, i)
        if value not in allowed:
            yield table, rid, fld, f"'{value}' is not an allowed {fld} ({', '.join(sorted(allowed))}).", ""
        elif dependent and not blank(row.get(dependent)) and row.get(dependent) not in by_value.get(value, []):
            yield table, rid, dependent, \
                f"{dependent.capitalize()} '{row.get(dependent)}' is not allowed for {value} " \
                f"({', '.join(by_value.get(value, [])) or 'none'}).", ""


def check_technology_controller(tables, p, as_of):
    required = p["required_controller"]
    controller_type = {c.get("controller_id"): c.get("controller_type") for c in tables.get("controllers", [])}
    for i, cell in enumerate(tables.get("cells", [])):
        tech = cell.get("technology")
        if tech not in required:
            continue                                        # unknown technology: VR-03
        needed, ctrl = required[tech], cell.get("controller_id")
        rid = record_id("cells", cell, i)
        if needed and blank(ctrl):
            yield "cells", rid, "controller_id", f"{tech} cell has no controller; it needs a {needed}.", ""
        elif needed and ctrl in controller_type and controller_type[ctrl] != needed:
            yield "cells", rid, "controller_id", \
                f"{tech} cell is linked to {ctrl} ({controller_type[ctrl]}); it needs a {needed}.", ""
        elif not needed and not blank(ctrl):
            yield "cells", rid, "controller_id", f"{tech} cells must not be linked to a controller (found {ctrl}).", ""


def check_sector_count(tables, p, as_of):
    linked = {}
    for sector in tables.get("sectors", []):
        linked[sector.get("site_id")] = linked.get(sector.get("site_id"), 0) + 1
    for i, site in enumerate(tables.get("sites", [])):
        raw = site.get("num_sectors")
        if blank(raw):
            continue
        rid = record_id("sites", site, i)
        declared, actual = as_int(raw), linked.get(site.get("site_id"), 0)
        if declared is None:
            yield "sites", rid, "num_sectors", "Number of sectors is not a whole number.", ""
        elif declared != actual:
            yield "sites", rid, "num_sectors", f"Declares {declared} sector(s) but {actual} are linked.", ""


def check_references(tables, p, as_of):
    for link in p["links"]:
        parents = {row.get(link["parent_field"]) for row in tables.get(link["parent"], [])}
        for i, row in enumerate(tables.get(link["table"], [])):
            value = row.get(link["field"])
            if not blank(value) and value not in parents:
                yield link["table"], record_id(link["table"], row, i), link["field"], \
                    f"{link['field']} '{value}' does not exist in {link['parent']}.", ""


def check_duplicate_sites(tables, p, as_of):
    seen = {}                                               # normalised name -> [(id, lat, lon)]
    for i, site in enumerate(tables.get("sites", [])):
        lat, lon = as_float(site.get("latitude")), as_float(site.get("longitude"))
        if blank(site.get("site_name")) or lat is None or lon is None:
            continue
        rid = record_id("sites", site, i)
        group = seen.setdefault(normalise_name(site["site_name"]), [])
        for other_id, other_lat, other_lon in group:
            gap = distance_m(lat, lon, other_lat, other_lon)
            if gap <= p["max_distance_m"]:
                yield "sites", rid, "site_id", \
                    f"Probably the same site as {other_id} (similar name, {gap:.0f} m apart).", other_id
                break
        group.append((rid, lat, lon))


def check_naming(tables, p, as_of):
    for pattern in p["patterns"]:
        regex = re.compile(pattern["regex"])
        for i, row in enumerate(tables.get(pattern["table"], [])):
            value = row.get(pattern["field"])
            if not blank(value) and not regex.fullmatch(str(value)):
                yield pattern["table"], record_id(pattern["table"], row, i), pattern["field"], \
                    f"'{value}' does not follow the naming convention (example: {pattern['example']}).", ""


def check_status_conflict(tables, p, as_of):
    statuses = {}
    for eq in tables.get("equipment", []):
        statuses.setdefault(eq.get("site_id"), []).append(eq.get("status"))
    for i, site in enumerate(tables.get("sites", [])):
        own = statuses.get(site.get("site_id"))
        if site.get("status") == p["active_status"] and own and all(s == p["retired_status"] for s in own):
            yield "sites", record_id("sites", site, i), "status", \
                f"Site is {p['active_status']} but all {len(own)} equipment item(s) are {p['retired_status']}.", ""


def check_stale_records(tables, p, as_of):
    cutoff = as_of - timedelta(days=p["max_age_days"])
    for i, row in enumerate(tables.get(p["table"], [])):
        raw = row.get(p["field"])
        if blank(raw):
            continue
        rid = record_id(p["table"], row, i)
        try:
            updated = date.fromisoformat(str(raw))
        except ValueError:
            yield p["table"], rid, p["field"], "Date is not valid (expected YYYY-MM-DD).", ""
            continue
        if updated < cutoff:
            yield p["table"], rid, p["field"], \
                f"Last updated {updated.isoformat()}, more than {p['max_age_days']} days ago.", ""


def check_value_format(tables, p, as_of):
    """A filled value that does not match its format. The value itself is never repeated in the message,
    because these fields can be sensitive (for example a landlord's phone number)."""
    regex = re.compile(p["regex"])
    for i, row in enumerate(tables.get(p["table"], [])):
        value = row.get(p["field"])
        if not blank(value) and not regex.fullmatch(str(value).strip()):
            yield p["table"], record_id(p["table"], row, i), p["field"], \
                f"{p['label']} is not in the expected format (example: {p['example']}).", ""


def check_anchor_technology(tables, p, as_of):
    """A cell of one technology needs a cell of its anchor technology on the same sector
    (5G non-standalone needs 4G)."""
    on_sector = {}
    for cell in tables.get("cells", []):
        on_sector.setdefault(cell.get("sector_id"), set()).add(cell.get("technology"))
    for i, cell in enumerate(tables.get("cells", [])):
        if cell.get("technology") == p["technology"] and p["anchor"] not in on_sector.get(cell.get("sector_id"), set()):
            yield "cells", record_id("cells", cell, i), "technology", \
                f"{p['technology']} cell has no {p['anchor']} cell on its sector to anchor to.", ""


CHECKS = {
    "required_fields": check_required_fields,
    "bounding_box": check_bounding_box,
    "allowed_values": check_allowed_values,
    "technology_controller": check_technology_controller,
    "sector_count": check_sector_count,
    "references": check_references,
    "duplicate_sites": check_duplicate_sites,
    "naming": check_naming,
    "status_conflict": check_status_conflict,
    "stale_records": check_stale_records,
    "value_format": check_value_format,
    "anchor_technology": check_anchor_technology,
}
REQUIRED_PARAMS = {
    "required_fields": {"fields"},
    "bounding_box": {"table", "latitude", "longitude", "min_latitude", "max_latitude", "min_longitude", "max_longitude"},
    "allowed_values": {"table", "field", "allowed"},
    "technology_controller": {"required_controller"},
    "sector_count": set(),
    "references": {"links"},
    "duplicate_sites": {"max_distance_m"},
    "naming": {"patterns"},
    "status_conflict": {"active_status", "retired_status"},
    "stale_records": {"table", "field", "max_age_days"},
    "value_format": {"table", "field", "regex", "example", "label"},
    "anchor_technology": {"technology", "anchor"},
}


# --------------------------------------------------------------------------- engine

def validate(tables: dict, catalogue: Catalogue, as_of: date) -> list:
    """Run every enabled rule and return the issues, in catalogue order."""
    issues = []
    for rule in catalogue.rules:
        if not rule.enabled:
            continue
        for table, rid, fld, message, related in CHECKS[rule.check](tables, rule.params, as_of):
            issues.append(Issue(rule.id, rule.name, rule.dimension, rule.severity, table, rid, fld,
                                message, rule.action, related))
    return issues

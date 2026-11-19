"""Publication gate: which corrected records may enter the trusted core tables.

Publishing copies a checked, corrected batch into `core`. A record is published
only if ALL of these hold:

1. no issue from a rule marked `blocks_publication: true` in the rule catalogue;
2. its primary key appears once in the batch (two copies: nobody knows which is right);
3. every value converts to the core type and meets the core constraints
   (the same limits the database enforces with CHECK constraints);
4. its parent records are published too, or already exist in core
   (a sector of a held-back site is held back as well, so nothing is orphaned).

Everything else is HELD BACK with a short reason (rule IDs or codes, never data
values), so engineers know what to fix. Warnings from non-blocking rules do not
stop a record. The database constraints stay the final safety net: if anything
slips through, the whole publication is refused and nothing changes.

This module is pure Python (no database), so the gate can be tested on its own.
"""
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from decimal import ROUND_HALF_UP, Decimal

from quality.engine import PRIMARY_KEY, as_float, as_int, blank, record_id

# Parents before children, so foreign keys are always satisfied
PUBLISH_ORDER = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")
PARENTS = {
    "sectors": [("site_id", "sites")],
    "cells": [("sector_id", "sectors"), ("controller_id", "controllers")],
    "equipment": [("site_id", "sites")],
    "transmission": [("site_id", "sites")],
}

REGIONS = {"Capital", "Muharraq", "Northern", "Southern"}
SITE_ID = re.compile(r"^BH-(CAP|MUH|NOR|SOU)-[0-9]{4}$")


@dataclass(frozen=True)
class CoreField:
    """The type and limits of one core column (mirrors the CHECK constraints in app/schema.py)."""
    kind: str = "text"              # text | int | decimal | date
    max_len: int = 0
    allowed: frozenset = frozenset()
    low: float | None = None
    high: float | None = None
    pattern: re.Pattern | None = None
    required: bool = True

    def convert(self, raw):
        """Return the typed value, or raise ValueError if it cannot be stored in core."""
        if blank(raw):
            if self.required:
                raise ValueError("missing")
            return None
        if self.kind == "int":
            value = as_int(raw)
            if value is None or not self.low <= value <= self.high:
                raise ValueError("out of range")
            return value
        if self.kind == "decimal":
            number = as_float(raw)
            if number is None or not self.low <= number <= self.high:
                raise ValueError("out of range")
            return Decimal(str(raw)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)   # as PostgreSQL rounds
        if self.kind == "date":
            return date.fromisoformat(str(raw))
        text = str(raw)
        if (self.max_len and len(text) > self.max_len) or (self.allowed and text not in self.allowed) \
                or (self.pattern and not self.pattern.fullmatch(text)):
            raise ValueError("not allowed")
        return text


def text(max_len, allowed=(), pattern=None, required=True) -> CoreField:
    return CoreField("text", max_len=max_len, allowed=frozenset(allowed), pattern=pattern, required=required)


CORE_FIELDS = {
    "controllers": {"controller_id": text(20), "controller_type": text(3, {"BSC", "RNC"}),
                    "region": text(20, REGIONS), "status": text(20)},
    "sites": {"site_id": text(20, pattern=SITE_ID), "site_name": text(100), "region": text(20, REGIONS),
              "latitude": CoreField("decimal", low=25.55, high=26.35),
              "longitude": CoreField("decimal", low=50.35, high=50.85),
              "site_type": text(20, {"Macro", "Micro", "Indoor", "Small Cell"}),
              "status": text(20, {"Planned", "Active", "Decommissioned"}),
              "num_sectors": CoreField("int", low=1, high=4),
              "on_air_date": CoreField("date", required=False), "last_updated": CoreField("date"),
              # optional: a site without them is published with a warning (VR-11 to VR-13); encrypted on the way in
              "access_info": text(300, required=False), "landlord_name": text(100, required=False),
              "landlord_phone": text(30, required=False)},
    "sectors": {"sector_id": text(30), "site_id": text(20), "sector_number": CoreField("int", low=1, high=4),
                "azimuth": CoreField("int", low=0, high=359)},
    "cells": {"cell_id": text(40), "sector_id": text(30), "technology": text(2, {"2G", "3G", "4G", "5G"}),
              "band": text(10), "controller_id": text(20, required=False),
              "status": text(20, {"Active", "Locked", "Decommissioned"})},
    "equipment": {"equipment_id": text(20), "site_id": text(20),
                  "equipment_type": text(20, {"Baseband", "Radio Unit", "Antenna"}), "vendor": text(30),
                  "model": text(30), "serial_number": text(40), "supported_technologies": text(20),
                  "status": text(20, {"Active", "Spare", "Decommissioned"})},
    "transmission": {"link_id": text(20), "site_id": text(20), "far_end_id": text(20),
                     "medium": text(20, {"Fibre", "Microwave"}),
                     "capacity_mbps": CoreField("int", low=100, high=10000),
                     "status": text(20, {"Active", "Decommissioned"})},
}


def to_core(table: str, row: dict) -> tuple:
    """(typed row, names of fields that cannot be stored in core)."""
    typed, bad = {}, []
    for name, spec in CORE_FIELDS[table].items():
        try:
            typed[name] = spec.convert(row.get(name))
        except ValueError:
            bad.append(name)
    if table == "cells" and not bad:              # same rule as the database constraint ck_cell_controller_rule
        needs_controller = typed["technology"] in ("2G", "3G")
        if needs_controller != (typed["controller_id"] is not None):
            bad.append("controller_id")
    return typed, bad


@dataclass
class Plan:
    rows: dict = field(default_factory=dict)        # table -> typed rows to publish
    held_back: list = field(default_factory=list)   # (table, record_id, "reason;reason")

    def counts(self) -> dict:
        held = Counter(table for table, _, _ in self.held_back)
        return {t: {"published": len(self.rows.get(t, [])), "held_back": held.get(t, 0)} for t in PUBLISH_ORDER}

    def reasons(self) -> dict:
        """How many held-back records carry each reason (a record may have several)."""
        found = Counter("core" if reason.startswith("core:") else reason       # field names grouped
                        for _, _, reasons in self.held_back for reason in reasons.split(";"))
        return dict(sorted(found.items()))


def plan_publication(tables: dict, issues: list, blocking_rules: set, existing: dict | None = None,
                     extra: dict | None = None) -> Plan:
    """Decide, record by record, what is published and what is held back (and why).

    tables:   the corrected batch (rows as dictionaries of text values)
    issues:   validation issues of exactly that data
    existing: IDs already in core per table (parents published earlier still count)
    extra:    more reasons to hold a record back, by (table, record ID): a site sheet adds new sites only
              (DC-61: "in-official-data", "same-site:<ID>")
    """
    existing = existing or {}
    blocked = {key: list(codes) for key, codes in (extra or {}).items()}
    for issue in issues:
        if issue.rule_id in blocking_rules:
            blocked.setdefault((issue.table, issue.record_id), []).append(issue.rule_id)

    plan = Plan()
    published = {table: set() for table in PUBLISH_ORDER}
    for table in PUBLISH_ORDER:
        rows = tables.get(table, [])
        ids = [record_id(table, row, i) for i, row in enumerate(rows)]
        copies = Counter(ids)
        plan.rows[table] = []
        for rid, row in zip(ids, rows):
            reasons = list(dict.fromkeys(blocked.get((table, rid), [])))      # rule IDs, no repeats
            if copies[rid] > 1:
                reasons.append("duplicate-id")
            typed, bad = to_core(table, row)
            if bad:
                reasons.append("core:" + ",".join(bad))
            for fk, parent in PARENTS.get(table, []):
                value = row.get(fk)
                if not blank(value) and value not in published[parent] and value not in existing.get(parent, ()):
                    reasons.append(f"parent:{parent}")
            if reasons:
                plan.held_back.append((table, rid, ";".join(reasons)))
            else:
                plan.rows[table].append(typed)
                published[table].add(typed[PRIMARY_KEY[table]])
    return plan


# --------------------------------------------------------------------------- before / after figures

def completeness_pct(tables: dict, mandatory: dict) -> float:
    """EM-01: share of mandatory fields that are filled, over all tables."""
    filled = total = 0
    for table, fields in mandatory.items():
        for row in tables.get(table, []):
            total += len(fields)
            filled += sum(1 for f in fields if not blank(row.get(f)))
    return round(100 * filled / total, 2) if total else 100.0


def published_tables(plan: Plan) -> dict:
    """The published records as plain tables, so the same rules can check them again."""
    return {table: [dict(row) for row in rows] for table, rows in plan.rows.items()}

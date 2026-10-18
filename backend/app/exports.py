"""Safe CSV exports through the API (W6; SR-12, TC-11, TC-26; threat model T-11, T-22, T-42).

GET /exports/sites, /exports/equipment, /exports/validation-issues?run_id=…, /exports/anomalies?run_id=…

Security behaviour of every export:
* it needs `data:export` (RAN Engineer, Data Analyst, Auditor) AND the read permission of the
  data itself, so an export never gives more than the role may already read;
* it is ALWAYS masked, whatever the role: coordinates to 2 decimals (about 1 km), serial
  numbers as ****1234, access and landlord details as "(provided)" (the phone as its last 4
  digits). A file leaves the system's control (it is e-mailed, copied, left in Downloads),
  so it carries the least sensitive form; an engineer who needs a precise value
  reads it through the API, one site at a time, where every read is checked and logged;
* text that a spreadsheet would run as a formula (starting with = + - @, also after spaces or
  in full-width form, or starting with a tab or line break) gets a leading apostrophe
  (OWASP "CSV injection"); numbers stay numbers; quotes, commas and line breaks inside a value
  are escaped by the csv module;
* trusted records carry their integrity status at the moment of export (verified, mismatch…),
  and a changed record is logged exactly as on any other read;
* at most MAX_ROWS rows (use a filter), a fixed file name (no user text in any header), never
  cached, and logged as `data_exported` (chained) with the export name, the filters and the
  number of rows, never the data. Many exports by one person are reported by SB-10.
"""
import csv
import io
import logging
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import NOT_ALLOWED, require, route_template
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_row
from app.integrity import statuses_on_read
from app.masking import generalise
from app.params import MAX_ID
from app.permissions import is_allowed
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import anomaly, anomaly_run, equipment, sites, validation_issue, validation_run


class TooLarge(BaseModel):
    detail: str


TOO_MANY_ROWS = "Too many rows for one export; use a filter"
CSV_FILE = {200: {"content": {"text/csv": {}}, "description": "A CSV file (UTF-8 with byte-order mark)"},
            400: {"model": TooLarge, "description": f"The export would have more than the row limit. {TOO_MANY_ROWS}"}}

router = APIRouter(prefix="/exports", tags=["Exports"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID, **CSV_FILE})
security_log = logging.getLogger("ran_security")

MAX_ROWS = 50_000
FORMULA_START = ("=", "+", "-", "@", "＝", "＋", "－", "＠")   # also the full-width forms
CONTROL_START = ("\t", "\r", "\n")
Region = Literal["Capital", "Muharraq", "Northern", "Southern"]
SiteStatus = Literal["Planned", "Active", "Decommissioned"]

SITE_COLUMNS = ["site_id", "site_name", "region", "latitude", "longitude", "site_type", "status", "num_sectors",
                "on_air_date", "last_updated", "access_info", "landlord_name", "landlord_phone",
                "last_publication_id", "integrity"]
SITE_DETAILS = ("access_info", "landlord_name", "landlord_phone")
EQUIPMENT_COLUMNS = ["equipment_id", "site_id", "equipment_type", "vendor", "model", "serial_number",
                     "supported_technologies", "status", "last_publication_id", "integrity"]
ISSUE_COLUMNS = ["issue_id", "run_id", "rule_id", "rule_name", "severity", "dimension", "table_name", "record_id",
                 "field", "message", "action", "related_id", "status"]
ANOMALY_COLUMNS = ["anomaly_id", "run_id", "detector_id", "detector_name", "score", "site_id", "table_name",
                   "record_id", "related_id", "message", "status", "triaged_by", "triaged_at_utc", "triage_note"]


# --------------------------------------------------------------------------- the CSV itself

def safe_cell(value):
    """One CSV cell that no spreadsheet will run as a formula."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, Decimal)):
        return value                                         # a number is never a formula
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, date):
        return value.isoformat()
    text = str(value)
    if text.startswith(CONTROL_START) or text.lstrip().startswith(FORMULA_START):
        return "'" + text
    return text


def to_csv(columns: list, rows: list) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")       # quotes, commas and line breaks escaped
    writer.writerow(columns)
    for row in rows:
        writer.writerow([safe_cell(row.get(column)) for column in columns])
    return ("﻿" + buffer.getvalue()).encode("utf-8")      # the byte-order mark lets Excel read UTF-8


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


# --------------------------------------------------------------------------- shared steps

def _also(current: AuthContext, permission: str, request: Request) -> None:
    """An export never shows more than the role may already read."""
    if not is_allowed(current.role, permission):
        security_log.warning("access_denied username=%s role=%s permission=%s route=%s",
                             current.username, current.role, permission, route_template(request))
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)


def _within_limit(conn: Connection, query) -> None:
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    if total > MAX_ROWS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, TOO_MANY_ROWS)


def _run_exists(conn: Connection, table, run_id: int) -> None:
    if conn.execute(select(table.c.run_id).where(table.c.run_id == run_id)).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found")


def _send(current: AuthContext, export: str, columns: list, rows: list, filters: dict, name: str) -> Response:
    described = " ".join(f"{key}={value}" for key, value in filters.items())
    security_log.info("data_exported export=%s rows=%s %s username=%s", export, len(rows), described, current.username)
    return Response(to_csv(columns, rows), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}_{date.today().isoformat()}.csv"',
                             "Cache-Control": "no-store"})          # Nginx adds nosniff and the other headers


# --------------------------------------------------------------------------- endpoints

@router.get("/sites", response_class=Response)
def export_sites(request: Request, region: Region | None = None,
                 site_status: SiteStatus | None = Query(None, alias="status"),
                 current: AuthContext = Depends(require("data:export")),
                 conn: Connection = Depends(get_connection)) -> Response:
    """Published sites as CSV: coordinates always to 2 decimals, integrity status per record."""
    _also(current, "sites:read", request)
    query = select(sites)
    if region:
        query = query.where(sites.c.region == region)
    if site_status:
        query = query.where(sites.c.status == site_status)
    _within_limit(conn, query)
    rows = conn.execute(query.order_by(sites.c.site_id)).mappings().all()
    integrity = statuses_on_read(conn, "sites", rows, current, request)
    out = []
    for row in rows:
        try:
            readable = decrypt_row("sites", row, "core")
            details = {field: generalise("sites", field, readable[field]) for field in SITE_DETAILS}
        except DecryptionError:
            details = {field: "(unreadable)" for field in SITE_DETAILS}    # integrity already says "mismatch"
        out.append(dict(row, integrity=integrity[row["site_id"]], **details,
                        **{field: _number(generalise("sites", field, row[field])) for field in ("latitude", "longitude")}))
    return _send(current, "sites", SITE_COLUMNS, out, {"region": region or "all", "status": site_status or "all"},
                 "sites")


@router.get("/equipment", response_class=Response)
def export_equipment(request: Request, region: Region | None = None,
                     current: AuthContext = Depends(require("data:export")),
                     conn: Connection = Depends(get_connection)) -> Response:
    """Published equipment as CSV: serial numbers always ****1234, integrity status per record."""
    _also(current, "sites:read", request)
    query = select(equipment)
    if region:
        query = query.where(equipment.c.site_id.in_(select(sites.c.site_id).where(sites.c.region == region)))
    _within_limit(conn, query)
    rows = conn.execute(query.order_by(equipment.c.equipment_id)).mappings().all()
    integrity = statuses_on_read(conn, "equipment", rows, current, request)
    out = []
    for row in rows:
        try:
            serial = generalise("equipment", "serial_number", decrypt_row("equipment", row, "core")["serial_number"])
        except DecryptionError:
            serial = "(unreadable)"                           # integrity already says "mismatch" for this record
        out.append(dict(row, serial_number=serial, integrity=integrity[row["equipment_id"]]))
    return _send(current, "equipment", EQUIPMENT_COLUMNS, out, {"region": region or "all"}, "equipment")


@router.get("/validation-issues", response_class=Response, responses=NOT_FOUND)
def export_issues(request: Request, run_id: int = Query(gt=0, le=MAX_ID),
                  severity: Literal["High", "Medium", "Low"] | None = None,
                  current: AuthContext = Depends(require("data:export")),
                  conn: Connection = Depends(get_connection)) -> Response:
    """Issues of one validation run as CSV (messages never contain precise coordinates or serials)."""
    _also(current, "validation:read", request)
    _run_exists(conn, validation_run, run_id)
    query = select(validation_issue).where(validation_issue.c.run_id == run_id)
    if severity:
        query = query.where(validation_issue.c.severity == severity)
    _within_limit(conn, query)
    rows = conn.execute(query.order_by(validation_issue.c.issue_id)).mappings().all()
    return _send(current, "validation_issues", ISSUE_COLUMNS, [dict(r) for r in rows],
                 {"run": run_id, "severity": severity or "all"}, f"validation_issues_run{run_id}")


@router.get("/anomalies", response_class=Response, responses=NOT_FOUND)
def export_anomalies(request: Request, run_id: int = Query(gt=0, le=MAX_ID),
                     current: AuthContext = Depends(require("data:export")),
                     conn: Connection = Depends(get_connection)) -> Response:
    """Findings of one anomaly run as CSV, highest score first, with their triage decisions."""
    _also(current, "anomalies:read", request)
    _run_exists(conn, anomaly_run, run_id)
    query = select(anomaly).where(anomaly.c.run_id == run_id)
    _within_limit(conn, query)
    rows = conn.execute(query.order_by(anomaly.c.score.desc(), anomaly.c.anomaly_id)).mappings().all()
    out = [dict(row, triaged_at_utc=row["triaged_at"]) for row in rows]
    return _send(current, "anomalies", ANOMALY_COLUMNS, out, {"run": run_id}, f"anomalies_run{run_id}")

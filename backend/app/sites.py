"""Read the published (trusted) site records in core, and the equipment of a site.

Security behaviour:
* every role may list sites (sites:read), but precise coordinates are shown only
  to roles holding sites:read_sensitive (RAN Engineer); everyone else gets them
  rounded to 2 decimals (about 1 km). Masking happens here, on the server, before
  the response is built (property-level authorisation, OWASP API3:2023);
* serial numbers are stored encrypted; the server decrypts them and then shows the
  full value only to RAN Engineers, the last 4 characters to other roles, and
  nothing to Interns. A value that cannot be decrypted is never guessed;
* the site's access information and landlord details (personal data) are stored
  encrypted too: full for RAN Engineers (they visit the sites), "(provided)" or the
  last 4 digits of the phone for other roles, so a gap can still be seen, and
  nothing for Interns;
* filters are fixed lists, IDs follow the site ID format, pages hold at most 100;
* every returned record is checked against its integrity seal ("integrity" field);
  a record changed outside publication shows "mismatch" and is logged.
"""
from datetime import date, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_row
from app.integrity import Status, statuses_on_read
from app.masking import mask
from app.params import MAX_OFFSET
from app.permissions import ANALYST, is_allowed
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import (anomaly, cells, correction_request, equipment, sectors, sites, transmission,
                        validation_issue, validation_run)

router = APIRouter(prefix="/sites", tags=["Sites"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})


class SiteOut(BaseModel):
    site_id: str
    site_name: str
    region: str
    latitude: str           # precise for engineers, about 1 km for everyone else
    longitude: str
    site_type: str
    status: str
    num_sectors: int
    on_air_date: date | None
    last_updated: date
    access_info: str | None         # how to get in: full for engineers, "(provided)" for others
    landlord_name: str | None       # personal data: full for engineers, "(provided)" for others
    landlord_phone: str | None      # personal data: full for engineers, ****1234 for others
    last_publication_id: int | None
    integrity: Status       # verified | mismatch (changed after publication) | unsealed | unknown_key


DETAILS = ("access_info", "landlord_name", "landlord_phone")


class EquipmentOut(BaseModel):
    equipment_id: str
    site_id: str
    equipment_type: str
    vendor: str
    model: str
    serial_number: str      # full for engineers, ****1234 for other roles, (hidden) for interns
    supported_technologies: str
    status: str
    last_publication_id: int | None
    integrity: Status


class SitePage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[SiteOut]


def _out(row, role: str, integrity: str) -> SiteOut:
    data = dict(row, integrity=integrity)
    for field in ("latitude", "longitude"):
        data[field] = str(mask("sites", field, f"{row[field]:.6f}", role))
    try:
        readable = decrypt_row("sites", row, "core")
        for field in DETAILS:
            data[field] = mask("sites", field, readable[field], role)
    except DecryptionError:
        data.update({field: "(unreadable)" for field in DETAILS})   # integrity already says "mismatch"
    return SiteOut(**{key: data[key] for key in SiteOut.model_fields})


@router.get("", response_model=SitePage)
def list_sites(request: Request, region: Literal["Capital", "Muharraq", "Northern", "Southern"] | None = None,
               site_status: Literal["Planned", "Active", "Decommissioned"] | None = Query(None, alias="status"),
               limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
               current: AuthContext = Depends(require("sites:read")),
               conn: Connection = Depends(get_connection)) -> SitePage:
    """Published sites, ordered by ID. Coordinates are masked unless your role may see them."""
    query = select(sites)
    if region:
        query = query.where(sites.c.region == region)
    if site_status:
        query = query.where(sites.c.status == site_status)
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(sites.c.site_id).limit(limit).offset(offset)).mappings().all()
    integrity = statuses_on_read(conn, "sites", rows, current, request)
    return SitePage(total=total, limit=limit, offset=offset,
                    items=[_out(row, current.role, integrity[row["site_id"]]) for row in rows])


SiteId = Annotated[str, Path(max_length=20, pattern=r"^[A-Za-z0-9_-]+$")]


def _site(conn: Connection, site_id: str):
    row = conn.execute(select(sites).where(sites.c.site_id == site_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    return row


@router.get("/{site_id}", response_model=SiteOut, responses=NOT_FOUND)
def get_site(request: Request, site_id: SiteId,
             current: AuthContext = Depends(require("sites:read")),
             conn: Connection = Depends(get_connection)) -> SiteOut:
    row = _site(conn, site_id)
    integrity = statuses_on_read(conn, "sites", [row], current, request)
    return _out(row, current.role, integrity[row["site_id"]])


@router.get("/{site_id}/equipment", response_model=list[EquipmentOut], responses=NOT_FOUND)
def site_equipment(request: Request, site_id: SiteId,
                   current: AuthContext = Depends(require("sites:read")),
                   conn: Connection = Depends(get_connection)) -> list[EquipmentOut]:
    """Published equipment of one site. Serial numbers are decrypted on the server, then masked by role."""
    _site(conn, site_id)
    rows = conn.execute(select(equipment).where(equipment.c.site_id == site_id)
                        .order_by(equipment.c.equipment_id)).mappings().all()
    integrity = statuses_on_read(conn, "equipment", rows, current, request)    # logs any record changed
    items = []
    for row in rows:
        try:
            serial = mask("equipment", "serial_number", decrypt_row("equipment", row, "core")["serial_number"],
                          current.role)
        except DecryptionError:
            serial = "(unreadable)"                    # integrity already shows "mismatch" for this record
        data = dict(row, serial_number=serial, integrity=integrity[row["equipment_id"]])
        items.append(EquipmentOut(**{key: data[key] for key in EquipmentOut.model_fields}))
    return items


# --------------------------------------------------------------------------- one site's profile (DC-38)

class CellOut(BaseModel):
    cell_id: str
    sector_id: str
    technology: str
    band: str
    controller_id: str | None
    status: str
    integrity: Status


class SectorOut(BaseModel):
    sector_id: str
    sector_number: int
    azimuth: int
    integrity: Status
    cells: list[CellOut]


class LinkOut(BaseModel):
    link_id: str
    far_end_id: str
    medium: str
    capacity_mbps: int
    status: str
    integrity: Status


class NetworkOut(BaseModel):
    site_id: str
    sectors: list[SectorOut]
    links: list[LinkOut]


def _network(conn: Connection, site_id: str) -> tuple:
    found_sectors = conn.execute(select(sectors).where(sectors.c.site_id == site_id)
                                 .order_by(sectors.c.sector_number, sectors.c.sector_id)).mappings().all()
    found_cells = conn.execute(select(cells).where(cells.c.sector_id.in_([r["sector_id"] for r in found_sectors]))
                               .order_by(cells.c.cell_id)).mappings().all() if found_sectors else []
    links = conn.execute(select(transmission).where(transmission.c.site_id == site_id)
                         .order_by(transmission.c.link_id)).mappings().all()
    return found_sectors, found_cells, links


@router.get("/{site_id}/network", response_model=NetworkOut, responses=NOT_FOUND)
def site_network(request: Request, site_id: SiteId, current: AuthContext = Depends(require("sites:read")),
                 conn: Connection = Depends(get_connection)) -> NetworkOut:
    """A published site's sectors with their cells, and its transmission links; every record checked against its
    seal. None of these fields is sensitive."""
    _site(conn, site_id)
    found_sectors, found_cells, links = _network(conn, site_id)
    sealed = {table: statuses_on_read(conn, table, rows, current, request)
              for table, rows in (("sectors", found_sectors), ("cells", found_cells), ("transmission", links))}
    by_sector = {}
    for row in found_cells:
        by_sector.setdefault(row["sector_id"], []).append(
            CellOut(**{k: row[k] for k in CellOut.model_fields if k != "integrity"},
                    integrity=sealed["cells"][row["cell_id"]]))
    return NetworkOut(
        site_id=site_id,
        sectors=[SectorOut(sector_id=r["sector_id"], sector_number=r["sector_number"], azimuth=r["azimuth"],
                           integrity=sealed["sectors"][r["sector_id"]], cells=by_sector.get(r["sector_id"], []))
                 for r in found_sectors],
        links=[LinkOut(**{k: r[k] for k in LinkOut.model_fields if k != "integrity"},
                       integrity=sealed["transmission"][r["link_id"]]) for r in links])


class SiteIssue(BaseModel):
    issue_id: int
    run_id: int
    batch_id: int
    rule_id: str
    rule_name: str
    severity: str
    table_name: str
    record_id: str
    field: str
    message: str
    status: str


class SiteCorrection(BaseModel):
    request_id: int
    batch_id: int
    table_name: str
    record_id: str
    action: str
    field: str
    status: str
    proposed_by: str
    proposed_at: datetime
    decided_by: str | None


class SiteFinding(BaseModel):
    anomaly_id: int
    run_id: int
    detector_id: str
    detector_name: str
    score: int
    table_name: str
    record_id: str
    message: str
    status: str


class HistoryOut(BaseModel):
    site_id: str
    records: int                                  # the site and its published sectors, cells, equipment and links
    issues: list[SiteIssue] | None                # None: not for your role (validation:read)
    corrections: list[SiteCorrection] | None      # None: not for your role (corrections:read); an Analyst: own only
    findings: list[SiteFinding] | None            # None: not for your role (anomalies:read)


HISTORY_ROWS = 100


@router.get("/{site_id}/history", response_model=HistoryOut, responses=NOT_FOUND)
def site_history(site_id: SiteId, current: AuthContext = Depends(require("sites:read")),
                 conn: Connection = Depends(get_connection)) -> HistoryOut:
    """What happened to a published site, newest first (at most 100 of each): issues found on it, or on its
    sectors, cells, equipment and links, in the checks of every upload; corrections proposed for them; anomaly
    findings on the site. Each part only for a role that may read it; no value of a record, only messages."""
    _site(conn, site_id)
    found_sectors, found_cells, links = _network(conn, site_id)
    units = conn.execute(select(equipment.c.equipment_id).where(equipment.c.site_id == site_id)).scalars().all()
    ids = {site_id, *(r["sector_id"] for r in found_sectors), *(r["cell_id"] for r in found_cells),
           *(r["link_id"] for r in links), *units}
    role = current.role
    issues = corrections = findings = None
    if is_allowed(role, "validation:read"):
        rows = conn.execute(select(validation_issue, validation_run.c.batch_id)
                            .join(validation_run, validation_run.c.run_id == validation_issue.c.run_id)
                            .where(validation_issue.c.record_id.in_(ids))
                            .order_by(validation_issue.c.issue_id.desc()).limit(HISTORY_ROWS)).mappings().all()
        issues = [SiteIssue(**{k: r[k] for k in SiteIssue.model_fields}) for r in rows]
    if is_allowed(role, "corrections:read"):
        query = select(correction_request).where(correction_request.c.record_id.in_(ids))
        if role == ANALYST:
            query = query.where(correction_request.c.proposed_by == current.username)   # own requests only
        rows = conn.execute(query.order_by(correction_request.c.request_id.desc()).limit(HISTORY_ROWS)).mappings()
        corrections = [SiteCorrection(**{k: r[k] for k in SiteCorrection.model_fields}) for r in rows]
    if is_allowed(role, "anomalies:read"):
        rows = conn.execute(select(anomaly).where(anomaly.c.site_id == site_id)
                            .order_by(anomaly.c.anomaly_id.desc()).limit(HISTORY_ROWS)).mappings().all()
        findings = [SiteFinding(**{k: r[k] for k in SiteFinding.model_fields}) for r in rows]
    return HistoryOut(site_id=site_id, records=len(ids), issues=issues, corrections=corrections, findings=findings)

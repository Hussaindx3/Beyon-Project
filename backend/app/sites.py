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
from datetime import date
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
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import equipment, sites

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

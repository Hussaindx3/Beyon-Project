"""Read the published (trusted) site records in core.

Security behaviour:
* every role may list sites (sites:read), but precise coordinates are shown only
  to roles holding sites:read_sensitive (RAN Engineer); everyone else gets them
  rounded to 2 decimals (about 1 km). Masking happens here, on the server, before
  the response is built (property-level authorisation, OWASP API3:2023);
* filters are fixed lists, IDs follow the site ID format, pages hold at most 100;
* every returned record is checked against its integrity seal ("integrity" field);
  a record changed outside publication shows "mismatch" and is logged.
"""
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.integrity import Status, statuses_on_read
from app.masking import mask
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import sites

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
    last_publication_id: int | None
    integrity: Status       # verified | mismatch (changed after publication) | unsealed | unknown_key


class SitePage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[SiteOut]


def _out(row, role: str, integrity: str) -> SiteOut:
    data = dict(row, integrity=integrity)
    for field in ("latitude", "longitude"):
        data[field] = str(mask("sites", field, f"{row[field]:.6f}", role))
    return SiteOut(**{key: data[key] for key in SiteOut.model_fields})


@router.get("", response_model=SitePage)
def list_sites(request: Request, region: Literal["Capital", "Muharraq", "Northern", "Southern"] | None = None,
               site_status: Literal["Planned", "Active", "Decommissioned"] | None = Query(None, alias="status"),
               limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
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


@router.get("/{site_id}", response_model=SiteOut, responses=NOT_FOUND)
def get_site(request: Request, site_id: str = Path(max_length=20, pattern=r"^[A-Za-z0-9_-]+$"),
             current: AuthContext = Depends(require("sites:read")),
             conn: Connection = Depends(get_connection)) -> SiteOut:
    row = conn.execute(select(sites).where(sites.c.site_id == site_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    integrity = statuses_on_read(conn, "sites", [row], current, request)
    return _out(row, current.role, integrity[row["site_id"]])

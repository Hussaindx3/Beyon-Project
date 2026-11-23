"""Site sheets (DC-61): new sites from one file, added to the official data after a second engineer approves.

A department often has its new sites in one sheet rather than in the month's six files. This adds them the
same safe way as the monthly upload, without another way into the official data:

* one Excel (.xlsx) or CSV file whose first row is the site columns of the data dictionary; it is read with
  the same guards as Check a sheet (type, size, zip bombs, no macros, defusedxml, no formula evaluated) and
  stored in staging as a batch of source 'site-sheet', encrypted like any upload; the file name is not kept;
* every rule checks it at once (a validation run): a record with a blocking problem is kept out;
* a site sheet ADDS NEW SITES ONLY: a site already in the official data is kept out (its changes come with the
  monthly upload), and so is a site that is probably the same as an official one (similar name, within the
  distance of rule VR-07);
* every kept-out row says why, in words (the rule's message, never a sensitive value);
* only a RAN Engineer other than the one who uploaded it may approve or refuse it (separation of duties, as
  for corrections), or the manager (Admin) when no engineer can; an Admin also creates accounts, so an Admin
  never decides a sheet from an account made in the last NEW_ACCOUNT_DAYS days (a made-up account cannot be
  used at once to add sites alone), and every Admin decision is logged as a high-risk action for the Auditor;
  approval is a publication of the sheet's run, sealed like every publication; a sheet cannot be published
  through POST /publications, so no one adds sites alone;
* a refusal is kept in app.site_sheet_decision (insert-only).
"""
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.loader import safe_file_name, store_batch
from app.params import Id, MAX_OFFSET
from app.permissions import ADMIN
from app.publications import SITE_SHEET, publish_run
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED, ErrorMessage
from app.schema import (RAN_COLUMNS, core_tables, load_batch, publication, publication_holdback,
                        site_sheet_decision, users, validation_issue, validation_run)
from app.validation import create_run, read_batch
from quality.engine import as_float, blank, distance_m, load_catalogue, normalise_name, record_id
from quality.publish import plan_publication
from quality.sheets import MAX_BYTES, SheetError, clean, read_bytes

router = APIRouter(prefix="/site-sheets", tags=["Site sheets"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

SITE_SHEET_PATH = "/site-sheets"
NEW_ACCOUNT_DAYS = 7                 # an Admin decides only sheets from accounts older than this
MAX_SITES = 5_000                    # a department's sheet of new sites; a whole network comes as the monthly upload
COLUMNS = RAN_COLUMNS["sites"]
REFUSED = {409: {"model": ErrorMessage, "description": "The sheet was already decided, or has no site to add"}}
SHEET_ERRORS = {413: {"model": ErrorMessage, "description": "The file is too large"},
                415: {"model": ErrorMessage, "description": "Not an Excel (.xlsx) or CSV file"}}

IN_OFFICIAL = "in-official-data"
SAME_SITE = "same-site:"
WORDS = {IN_OFFICIAL: "Already in the official data: a site sheet adds new sites only; changes to a site come "
                      "with the monthly upload.",
         "duplicate-id": "The same site ID is in the sheet more than once."}
NO_SECTOR_YET = "Its sectors are not linked yet: they come with the monthly upload (VR-05)."


class SheetRow(BaseModel):
    row: int                                  # the row in the file (1 is the column names)
    site_id: str | None
    site_name: str | None
    region: str | None
    outcome: Literal["To add", "Added", "Kept out"]
    reason: str                               # why it is kept out, in words; empty when it is (to be) added
    warnings: str                             # problems that do not keep it out (e.g. its sectors not yet linked)


class SiteSheetOut(BaseModel):
    sheet_id: int                             # the batch of the sheet
    run_id: int
    uploaded_by: str
    uploaded_at: datetime
    status: Literal["Waits for approval", "Nothing to add", "Added", "Refused"]
    rows: int
    to_add: int                               # sites that are (or were) added
    kept_out: int
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str | None = None
    publication_id: int | None = None
    items: list[SheetRow] = []                # only for one sheet (GET /site-sheets/{id})


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(None, max_length=500, description="Why it is refused (shown to the uploader)")


# --------------------------------------------------------------------------- reading the file

def cell(value) -> str | None:
    """One cell as text: dates as YYYY-MM-DD, empty as None, control characters removed."""
    if isinstance(value, datetime):
        value = value.date()
    if hasattr(value, "isoformat") and not isinstance(value, str):
        return value.isoformat()
    text = clean(value, 1000)
    return text or None


def read_sites(data: bytes, file_name: str) -> list:
    """The site rows of one file, or SheetError (its message never contains a value from the file)."""
    rows = [r for r in read_bytes(data, Path(safe_file_name(file_name)).suffix)
            if any(not blank(cell(c)) for c in r)]
    if not rows or [(cell(c) or "").lower() for c in rows[0]] != COLUMNS:
        raise SheetError(f"The first row must be the site columns, in this order: {', '.join(COLUMNS)} "
                         "(docs/data_dictionary.md)")
    if len(rows) == 1:
        raise SheetError("The sheet has the site columns but no site under them")
    if len(rows) - 1 > MAX_SITES:
        raise SheetError(f"More than {MAX_SITES:,} sites: send the whole network as the monthly upload")
    sites = []
    for number, row in enumerate(rows[1:], start=2):
        if len(row) > len(COLUMNS):
            raise SheetError(f"Row {number} has more values than there are columns")
        sites.append({column: cell(row[i]) if i < len(row) else None for i, column in enumerate(COLUMNS)})
    return sites


# --------------------------------------------------------------------------- what the sheet adds, and why not

def new_sites_only(sites: list, official: list, max_distance_m: float) -> dict:
    """Reasons, by (table, site ID), to keep a sheet's site out: it is in the official data already, or it is
    probably an official site under another ID (similar name, within the distance of VR-07)."""
    known = {row["site_id"] for row in official}
    by_name = {}
    for row in official:
        lat, lon = as_float(row["latitude"]), as_float(row["longitude"])
        if not blank(row["site_name"]) and lat is not None and lon is not None:
            by_name.setdefault(normalise_name(row["site_name"]), []).append((row["site_id"], lat, lon))
    extra = {}
    for index, site in enumerate(sites):
        rid = record_id("sites", site, index)
        if site.get("site_id") in known:
            extra[("sites", rid)] = [IN_OFFICIAL]
            continue
        lat, lon = as_float(site.get("latitude")), as_float(site.get("longitude"))
        if blank(site.get("site_name")) or lat is None or lon is None:
            continue
        twin = next((sid for sid, olat, olon in by_name.get(normalise_name(site["site_name"]), [])
                     if distance_m(lat, lon, olat, olon) <= max_distance_m), None)
        if twin:
            extra[("sites", rid)] = [f"{SAME_SITE}{twin}"]
    return extra


def in_words(codes: str, messages: dict) -> str:
    """Hold-back codes as sentences: a rule's own message, or the meaning of the code."""
    words, codes = [], codes.split(";")
    if any(code.startswith("VR-") for code in codes):       # the rule says it better than the column check
        codes = [code for code in codes if not code.startswith("core:")]
    for code in codes:
        if code.startswith("VR-"):
            words += [f"{message} ({code})" for message in messages.get(code, [])] or [f"Rule {code}."]
        elif code.startswith(SAME_SITE):
            words.append(f"Probably the same site as {code.removeprefix(SAME_SITE)}, already in the official data "
                         "(similar name, close by).")
        elif code.startswith("core:"):
            words.append(f"A value the official data cannot take: {code.removeprefix('core:').replace(',', ', ')}.")
        else:
            words.append(WORDS.get(code, code))
    return " ".join(words)


def _sheet(conn: Connection, sheet_id: int):
    batch = conn.execute(select(load_batch).where(load_batch.c.batch_id == sheet_id,
                                                  load_batch.c.source == SITE_SHEET)).mappings().first()
    if batch is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site sheet not found")
    return batch


def _official(conn: Connection) -> list:
    sites = core_tables["sites"]
    return [dict(r) for r in conn.execute(select(sites.c.site_id, sites.c.site_name, sites.c.latitude,
                                                 sites.c.longitude)).mappings()]


def describe(conn: Connection, batch, items: bool) -> SiteSheetOut:
    """A sheet as it stands: before approval what it would add, after it what it added."""
    run = conn.execute(select(validation_run).where(validation_run.c.batch_id == batch["batch_id"])
                       .order_by(validation_run.c.run_id.desc())).mappings().first()
    sites = read_batch(conn, batch["batch_id"])["sites"]
    issues = [SimpleNamespace(rule_id=r["rule_id"], table=r["table_name"], record_id=r["record_id"],
                              message=r["message"])
              for r in conn.execute(select(validation_issue).where(validation_issue.c.run_id == run["run_id"]))
              .mappings()]
    published = conn.execute(select(publication).where(publication.c.run_id == run["run_id"])).mappings().first()
    refused = conn.execute(select(site_sheet_decision).where(
        site_sheet_decision.c.batch_id == batch["batch_id"])).mappings().first()
    catalogue = load_catalogue()
    if published:                              # what the publication did, as it was decided then
        kept = {r["record_id"]: r["reasons"] for r in conn.execute(select(publication_holdback).where(
            publication_holdback.c.publication_id == published["publication_id"])).mappings()}
    else:                                      # what approving it now would do
        blocking = {rule.id for rule in catalogue.rules if rule.enabled and rule.blocks_publication}
        distance = next(rule.params["max_distance_m"] for rule in catalogue.rules if rule.check == "duplicate_sites")
        plan = plan_publication({name: (sites if name == "sites" else []) for name in RAN_COLUMNS}, issues,
                                blocking, {"sites": set()}, new_sites_only(sites, _official(conn), distance))
        kept = {rid: reasons for _, rid, reasons in plan.held_back}
    blocking_ids = {rule.id for rule in catalogue.rules if rule.blocks_publication}
    rows = []
    for index, site in enumerate(sites):
        rid = record_id("sites", site, index)
        mine = [i for i in issues if i.table == "sites" and i.record_id == rid]
        messages = {}
        for issue in mine:
            messages.setdefault(issue.rule_id, []).append(issue.message)
        warnings = " ".join(NO_SECTOR_YET if i.rule_id == "VR-05" else f"{i.message} ({i.rule_id})"
                            for i in mine if i.rule_id not in blocking_ids)
        outcome = "Kept out" if rid in kept else "Added" if published else "To add"
        rows.append(SheetRow(row=index + 2, site_id=site.get("site_id"), site_name=site.get("site_name"),
                             region=site.get("region"), outcome=outcome,
                             reason=in_words(kept[rid], messages) if rid in kept else "", warnings=warnings))
    to_add = sum(1 for r in rows if r.outcome != "Kept out")
    state = ("Added" if published else "Refused" if refused else
             "Waits for approval" if to_add else "Nothing to add")
    return SiteSheetOut(
        sheet_id=batch["batch_id"], run_id=run["run_id"], uploaded_by=batch["loaded_by"],
        uploaded_at=batch["loaded_at"], status=state, rows=len(rows), to_add=to_add, kept_out=len(rows) - to_add,
        decided_by=(published or {}).get("published_by") or (refused or {}).get("decided_by"),
        decided_at=(published or {}).get("published_at") or (refused or {}).get("decided_at"),
        note=(refused or {}).get("note"), publication_id=(published or {}).get("publication_id"),
        items=rows if items else [])


def _second_person(conn: Connection, batch, current: AuthContext, action: str) -> None:
    """Separation of duties: never one's own sheet; an Admin (who creates accounts) never a sheet from an account
    made in the last NEW_ACCOUNT_DAYS days."""
    if batch["loaded_by"] == current.username:
        security_log.warning("site_sheet_refused reason=own_sheet action=%s sheet=%s username=%s",
                             action, batch["batch_id"], current.username)
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "Another engineer must approve or refuse a site sheet: you uploaded this one")
    if current.role == ADMIN:
        # the account that had this name when the sheet came (a deleted account's name may be given again, DC-66)
        times = [t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t for t in conn.execute(
            select(users.c.created_at).where(users.c.username == batch["loaded_by"])).scalars()]
        made = max((t for t in times if t <= batch_time(batch)), default=None)
        if made is None or made > batch_time(batch) - timedelta(days=NEW_ACCOUNT_DAYS):
            security_log.warning("site_sheet_refused reason=new_account action=%s sheet=%s username=%s",
                                 action, batch["batch_id"], current.username)
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                f"The account that uploaded this sheet is less than {NEW_ACCOUNT_DAYS} days old: "
                                "an engineer decides it, not the Admin")


def batch_time(batch) -> datetime:
    when = batch["loaded_at"]
    return when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when


# --------------------------------------------------------------------------- the routes

@router.post("", response_model=SiteSheetOut, status_code=status.HTTP_201_CREATED,
             responses={**SHEET_ERRORS})
def upload_site_sheet(file: UploadFile = File(description="One Excel (.xlsx) or CSV file whose first row is the "
                                                          "site columns, up to 20 MB"),
                      current: AuthContext = Depends(require("datasets:upload")),
                      conn: Connection = Depends(get_connection)) -> SiteSheetOut:
    """Upload one sheet of new sites. It is checked at once; another engineer then approves (or refuses) it."""
    data = file.file.read(MAX_BYTES + 1)                       # never more than the limit
    try:
        sites = read_sites(data, file.filename or "")
    except SheetError as error:
        security_log.warning("site_sheet_file_rejected status=%s username=%s", error.status, current.username)
        raise HTTPException(error.status, str(error)) from None
    batch = store_batch(conn, {name: (sites if name == "sites" else []) for name in RAN_COLUMNS},
                        source=SITE_SHEET, loaded_by=current.username)
    create_run(conn, batch["batch_id"], current.username, True)
    conn.commit()
    out = describe(conn, _sheet(conn, batch["batch_id"]), items=True)
    security_log.info("site_sheet_uploaded sheet=%s rows=%s to_add=%s kept_out=%s username=%s",
                      out.sheet_id, out.rows, out.to_add, out.kept_out, current.username)
    return out


@router.get("", response_model=list[SiteSheetOut])
def list_site_sheets(limit: int = Query(20, ge=1, le=50), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                     current: AuthContext = Depends(require("site_sheets:read")),
                     conn: Connection = Depends(get_connection)) -> list[SiteSheetOut]:
    """Site sheets, newest first, with what each adds (or added) and its state."""
    batches = conn.execute(select(load_batch).where(load_batch.c.source == SITE_SHEET)
                           .order_by(load_batch.c.batch_id.desc()).limit(limit).offset(offset)).mappings().all()
    return [describe(conn, batch, items=False) for batch in batches]


@router.get("/{sheet_id}", response_model=SiteSheetOut, responses=NOT_FOUND)
def get_site_sheet(sheet_id: Id, current: AuthContext = Depends(require("site_sheets:read")),
                   conn: Connection = Depends(get_connection)) -> SiteSheetOut:
    """One sheet, row by row: each site to add (or added), or kept out and why."""
    return describe(conn, _sheet(conn, sheet_id), items=True)


@router.post("/{sheet_id}/approve", response_model=SiteSheetOut, responses={**NOT_FOUND, **REFUSED})
def approve_site_sheet(sheet_id: Id, current: AuthContext = Depends(require("site_sheets:decide")),
                       conn: Connection = Depends(get_connection)) -> SiteSheetOut:
    """Add the sheet's new sites to the official data (a publication, sealed); never by the uploader."""
    batch = _sheet(conn, sheet_id)
    _second_person(conn, batch, current, "approve")
    before = describe(conn, batch, items=False)
    if before.status != "Waits for approval":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This sheet cannot be approved: {before.status.lower()}")
    catalogue = load_catalogue()
    distance = next(rule.params["max_distance_m"] for rule in catalogue.rules if rule.check == "duplicate_sites")
    sites = read_batch(conn, sheet_id)["sites"]
    publication_id = publish_run(conn, before.run_id, current, new_sites_only(sites, _official(conn), distance))
    out = describe(conn, batch, items=True)
    (security_log.warning if current.role == ADMIN else security_log.info)(        # the Admin: high risk
        "site_sheet_approved sheet=%s publication=%s added=%s role=%s username=%s",
        sheet_id, publication_id, out.to_add, current.role, current.username)
    return out


@router.post("/{sheet_id}/reject", response_model=SiteSheetOut, responses={**NOT_FOUND, **REFUSED})
def reject_site_sheet(sheet_id: Id, body: Decision, current: AuthContext = Depends(require("site_sheets:decide")),
                      conn: Connection = Depends(get_connection)) -> SiteSheetOut:
    """Refuse a sheet: nothing is added; the note says why. Never by the uploader."""
    batch = _sheet(conn, sheet_id)
    _second_person(conn, batch, current, "reject")
    before = describe(conn, batch, items=False)
    if before.status not in ("Waits for approval", "Nothing to add"):
        raise HTTPException(status.HTTP_409_CONFLICT, f"This sheet cannot be refused: {before.status.lower()}")
    conn.execute(insert(site_sheet_decision).values(batch_id=sheet_id, decision="rejected",
                                                    decided_by=current.username, note=body.note))
    conn.commit()
    (security_log.warning if current.role == ADMIN else security_log.info)(
        "site_sheet_declined sheet=%s role=%s username=%s", sheet_id, current.role, current.username)
    return describe(conn, batch, items=True)

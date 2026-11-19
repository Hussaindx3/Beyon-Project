"""Publication: move a reviewed, corrected batch into the trusted core tables.

Flow: upload -> validation run with approved corrections -> an engineer reviews
that run -> POST /publications {"run_id": ...}.

Security behaviour:
* only RAN Engineers may publish (permission core:publish);
* "what you reviewed is what gets published": the run must be a corrected run,
  and publication is refused (409) if the rules, the approved corrections or the
  result changed since that run, or if the run was already published;
* records with a blocking issue, duplicate IDs, values the core tables would
  refuse, or a parent that is held back are not published; they are listed
  with their reasons (rule IDs and codes only, never data values);
* all or nothing: one database transaction; if the database refuses anything,
  nothing at all is published;
* the publication record and its held-back list are insert-only for the API;
* every published record is sealed (HMAC-SHA256) in the same transaction, so any
  later change outside publication is detected (see app/integrity.py);
* sensitive fields are encrypted before they are written to core (app/field_crypto.py);
* the raw upload in staging is never changed.
"""
import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, insert, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from app.auth import AuthContext
from app.authz import require
from app.db import get_connection
from app.field_crypto import encrypt_row
from app.integrity import seal_publication
from app.params import Id, MAX_ID, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED, UNAVAILABLE, ErrorMessage
from app.schema import RAN_COLUMNS, core_tables, load_batch, publication, publication_holdback, validation_run
from app.validation import approved_corrections, read_batch
from quality.corrections import apply_corrections
from quality.engine import PRIMARY_KEY, CatalogueError, load_catalogue, validate
from quality.publish import PUBLISH_ORDER, completeness_pct, plan_publication, published_tables

router = APIRouter(prefix="/publications", tags=["Publication"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")
logger = logging.getLogger("ran_api")

REFUSED = {409: {"model": ErrorMessage,
                  "description": "Refused: the run was already published, the rules or approved corrections "
                                 "changed since the run, stored data failed an integrity check, or the database "
                                 "refused a record (nothing published)"}}


class PublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: int = Field(gt=0, le=MAX_ID, description="A corrected validation run you have reviewed")


class TableCounts(BaseModel):
    published: int
    held_back: int


class Metrics(BaseModel):
    """Before and after cleaning (proposal EM-01 to EM-03)."""
    completeness_before_pct: float      # EM-01: mandatory fields filled in the raw upload
    completeness_after_pct: float       # EM-01: the same in the published records
    duplicate_sites_before: int         # EM-02
    duplicate_sites_after: int          # EM-02
    issues_before: int                  # EM-03: issues in the raw upload
    issues_after_corrections: int       # EM-03: issues left after the approved corrections
    issues_in_published_data: int       # only non-blocking warnings can remain here
    resolution_rate_pct: float          # EM-03: share of the raw issues resolved by corrections
    sites_added: int | None = None      # sites new to the trusted data (DC-60); None for publications before it
    sites_updated: int | None = None    # sites already in the trusted data, written again


class PublicationOut(BaseModel):
    publication_id: int
    run_id: int
    batch_id: int
    published_by: str
    published_at: datetime
    catalogue_version: str
    catalogue_sha256: str
    corrections_applied: int
    records_published: int
    records_held_back: int
    by_table: dict[str, TableCounts]
    held_back_reasons: dict[str, int]
    metrics: Metrics


class HeldBack(BaseModel):
    table_name: str
    record_id: str
    reasons: str


class HeldBackPage(BaseModel):
    publication_id: int
    total: int
    limit: int
    offset: int
    items: list[HeldBack]


def _out(row) -> PublicationOut:
    return PublicationOut(**{key: row[key] for key in PublicationOut.model_fields})


def _get(conn: Connection, publication_id: int):
    row = conn.execute(select(publication).where(publication.c.publication_id == publication_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Publication not found")
    return row


def _refuse(reason: str, message: str, run_id: int, current: AuthContext) -> HTTPException:
    security_log.warning("publication_refused reason=%s run=%s username=%s", reason, run_id, current.username)
    return HTTPException(status.HTTP_409_CONFLICT, message)


def _upsert(conn: Connection, table, rows: list) -> None:
    """Insert new records and update existing ones (core never deletes: retire a record through its status)."""
    if not rows:
        return
    dialect = postgresql if conn.dialect.name == "postgresql" else sqlite
    statement = dialect.insert(table)
    key = PRIMARY_KEY[table.name]
    statement = statement.on_conflict_do_update(
        index_elements=[table.c[key]],
        set_={col.name: statement.excluded[col.name] for col in table.columns if col.name != key})
    conn.execute(statement, rows)


@router.post("", response_model=PublicationOut, status_code=status.HTTP_201_CREATED,
             responses={**NOT_FOUND, **REFUSED, **UNAVAILABLE})
def publish(body: PublishRequest, current: AuthContext = Depends(require("core:publish")),
            conn: Connection = Depends(get_connection)) -> PublicationOut:
    """Publish a reviewed corrected run into core. Blocked records are held back and listed."""
    run = conn.execute(select(validation_run).where(validation_run.c.run_id == body.run_id)).mappings().first()
    if run is not None and conn.execute(select(load_batch.c.source).where(
            load_batch.c.batch_id == run["batch_id"])).scalar_one_or_none() == SITE_SHEET:
        raise _refuse("site_sheet", "A site sheet is added through its approval by another engineer "
                                    "(POST /site-sheets/{id}/approve)", body.run_id, current)
    return _out(_get(conn, publish_run(conn, body.run_id, current)))


SITE_SHEET = "site-sheet"                    # load_batch.source of a site sheet (app/site_sheets.py, DC-61)


def publish_run(conn: Connection, run_id: int, current: AuthContext, extra: dict | None = None) -> int:
    """Publish one corrected run into core and return the publication's ID; `extra` holds more reasons to hold
    records back (a site sheet adds new sites only)."""
    body = PublishRequest(run_id=run_id)
    run = conn.execute(select(validation_run).where(validation_run.c.run_id == body.run_id)).mappings().first()
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Validation run not found")
    if run["kind"] != "corrected":
        raise HTTPException(422, "Publish from a corrected run (start one with apply_corrections: true)")
    done = conn.execute(select(publication.c.publication_id).where(publication.c.run_id == body.run_id)).first()
    if done:
        raise _refuse("already_published", f"This run was already published (publication {done[0]})",
                      body.run_id, current)
    try:
        catalogue = load_catalogue()
    except CatalogueError:
        logger.exception("Rule catalogue could not be loaded")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Rule catalogue unavailable")
    if catalogue.sha256 != run["catalogue_sha256"]:
        raise _refuse("catalogue_changed",
                      "The rule catalogue changed since this run; start a new corrected run and review it",
                      body.run_id, current)

    # Rebuild exactly what the run checked, and make sure nothing changed since it was reviewed
    raw = read_batch(conn, run["batch_id"])
    corrected, applied = apply_corrections(raw, approved_corrections(conn, run["batch_id"]))
    issues = validate(corrected, catalogue, run["as_of"])
    if applied != run["corrections_applied"] or len(issues) != run["issue_count"]:
        raise _refuse("data_changed",
                      "Approved corrections changed since this run; start a new corrected run and review it",
                      body.run_id, current)

    blocking = {rule.id for rule in catalogue.rules if rule.enabled and rule.blocks_publication}
    existing = {name: set(conn.execute(select(core_tables[name].c[PRIMARY_KEY[name]])).scalars())
                for name in ("controllers", "sites", "sectors")}
    plan = plan_publication(corrected, issues, blocking, existing, extra)

    raw_issues = validate(raw, catalogue, run["as_of"])
    remaining = validate(published_tables(plan), catalogue, run["as_of"])
    mandatory = next(rule.params["fields"] for rule in catalogue.rules if rule.check == "required_fields")
    metrics = Metrics(
        completeness_before_pct=completeness_pct(raw, mandatory),
        completeness_after_pct=completeness_pct(published_tables(plan), mandatory),
        duplicate_sites_before=sum(1 for i in raw_issues if i.rule_id == "VR-07"),
        duplicate_sites_after=sum(1 for i in remaining if i.rule_id == "VR-07"),
        issues_before=len(raw_issues), issues_after_corrections=len(issues),
        issues_in_published_data=len(remaining),
        resolution_rate_pct=round(100 * (len(raw_issues) - len(issues)) / len(raw_issues), 2) if raw_issues else 0.0)
    published_count = sum(len(rows) for rows in plan.rows.values())
    published_sites = {row["site_id"] for row in plan.rows.get("sites", [])}
    metrics.sites_added = len(published_sites - existing["sites"])            # Home: "+3 new in #6" (DC-60)
    metrics.sites_updated = len(published_sites & existing["sites"])

    try:
        publication_id = conn.execute(insert(publication).values(
            run_id=body.run_id, batch_id=run["batch_id"], published_by=current.username,
            catalogue_version=catalogue.version, catalogue_sha256=catalogue.sha256, corrections_applied=applied,
            records_published=published_count, records_held_back=len(plan.held_back),
            by_table=plan.counts(), held_back_reasons=plan.reasons(), metrics=metrics.model_dump(),
        ).returning(publication.c.publication_id)).scalar_one()
        for name in PUBLISH_ORDER:                                    # parents first; sensitive fields encrypted
            _upsert(conn, core_tables[name], [encrypt_row(name, {**row, "last_publication_id": publication_id}, "core")
                                              for row in plan.rows.get(name, [])])
        sealed = seal_publication(conn, publication_id)              # same transaction: sealed or nothing
        if plan.held_back:
            conn.execute(insert(publication_holdback), [
                {"publication_id": publication_id, "table_name": table, "record_id": rid, "reasons": reasons}
                for table, rid, reasons in plan.held_back])
        conn.commit()
    except DBAPIError:
        conn.rollback()                                               # all or nothing
        logger.exception("Publication refused by the database")      # details in the server log only
        security_log.warning("publication_failed run=%s username=%s", body.run_id, current.username)
        raise HTTPException(status.HTTP_409_CONFLICT, "The database refused the publication; nothing was changed")

    security_log.info("publication id=%s run=%s batch=%s published=%s held_back=%s sealed=%s username=%s "
                      "catalogue=%s", publication_id, body.run_id, run["batch_id"], published_count,
                      len(plan.held_back), sealed, current.username, catalogue.sha256[:12])
    return publication_id


@router.get("", response_model=list[PublicationOut])
def list_publications(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                      current: AuthContext = Depends(require("validation:read")),
                      conn: Connection = Depends(get_connection)) -> list[PublicationOut]:
    """Publications, newest first."""
    rows = conn.execute(select(publication).order_by(publication.c.publication_id.desc())
                        .limit(limit).offset(offset)).mappings().all()
    return [_out(row) for row in rows]


@router.get("/{publication_id}", response_model=PublicationOut, responses=NOT_FOUND)
def get_publication(publication_id: Id, current: AuthContext = Depends(require("validation:read")),
                    conn: Connection = Depends(get_connection)) -> PublicationOut:
    return _out(_get(conn, publication_id))


@router.get("/{publication_id}/held-back", response_model=HeldBackPage, responses=NOT_FOUND)
def held_back(publication_id: Id,
              table: Literal[tuple(RAN_COLUMNS)] | None = None,
              reason: str | None = Query(None, pattern=r"^[A-Za-z0-9:,_-]{2,40}$",
                                         description="For example VR-02, duplicate-id, parent:sites or core"),
              limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
              current: AuthContext = Depends(require("validation:read")),
              conn: Connection = Depends(get_connection)) -> HeldBackPage:
    """Records that were not published, and why (paged, at most 100 per page)."""
    _get(conn, publication_id)
    query = select(publication_holdback).where(publication_holdback.c.publication_id == publication_id)
    if table:
        query = query.where(publication_holdback.c.table_name == table)
    if reason:
        query = query.where(publication_holdback.c.reasons.contains(reason, autoescape=True))
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(publication_holdback.c.holdback_id).limit(limit).offset(offset)).mappings()
    items = [HeldBack(table_name=r["table_name"], record_id=r["record_id"], reasons=r["reasons"]) for r in rows]
    return HeldBackPage(publication_id=publication_id, total=total, limit=limit, offset=offset, items=items)

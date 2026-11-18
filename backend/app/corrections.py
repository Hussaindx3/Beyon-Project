"""Correction workflow (FR-05, SR-05): propose, then a DIFFERENT engineer approves.

Security behaviour:
* four-eyes rule (SoD-1): the proposer can never approve or reject their own
  request; checked here AND by a database constraint (defence in depth);
* a proposal cannot be edited after it is submitted: the database lets the API
  change only the decision columns;
* object-level access (BOLA, API1:2023): a Data Analyst sees only the requests
  they created; any other ID answers 404, exactly like one that does not exist;
  GET /corrections/counts gives every reader the same numbers by status for an
  upload (no request, no field, no name), so each role sees the same workflow step
  (DC-59); the Quick check already said how many approved corrections it applied;
* sensitive fields (precise coordinates, serial numbers) can only be proposed by
  roles allowed to see them, and are masked for everyone else;
* old and proposed serial numbers are stored encrypted, each bound to its request
  and to its role ("old" or "proposed"), so they cannot be swapped in the database;
* every proposal, approval, rejection and refused attempt is logged.
"""
import logging
from datetime import date, datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, func, insert, select, update
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import NOT_ALLOWED, require, route_template
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_correction, decrypt_row, encrypt_correction
from app.masking import can_see_sensitive, is_sensitive, mask
from app.params import Id, MAX_ID, MAX_OFFSET
from app.permissions import ANALYST
from app.responses import CONFLICT, FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import (RAN_COLUMNS, correction_request, load_batch, staging_tables, validation_issue,
                        validation_run)
from app.validation import unreadable
from quality.engine import PRIMARY_KEY

router = APIRouter(prefix="/corrections", tags=["Corrections"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

NUMERIC_FIELDS = {("sites", "latitude"), ("sites", "longitude"), ("sites", "num_sectors"),
                  ("sectors", "sector_number"), ("sectors", "azimuth"), ("transmission", "capacity_mbps")}
DATE_FIELDS = {("sites", "on_air_date"), ("sites", "last_updated")}


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_id: int = Field(gt=0, le=MAX_ID)
    table: Literal[tuple(RAN_COLUMNS)]
    record_id: str = Field(min_length=1, max_length=60)
    action: Literal["update", "exclude", "rename"]
    field: str = Field("", max_length=40, description="The field to change (update only)")
    proposed_value: str | None = Field(None, max_length=200)
    source_reference: str = Field(min_length=3, max_length=200, description="Where the correct value comes from")
    justification: str = Field(min_length=10, max_length=1000)
    issue_id: int | None = Field(None, gt=0, description="The validation issue this fixes (optional)")


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field("", max_length=1000)


class CorrectionCounts(BaseModel):
    """How many correction requests an upload has, by status: numbers only, the same for every reader."""
    pending: int
    approved: int
    rejected: int


class CorrectionOut(BaseModel):
    request_id: int
    batch_id: int
    table_name: str
    record_id: str
    action: str
    field: str
    old_value: str | None
    proposed_value: str | None
    source_reference: str
    justification: str
    issue_id: int | None
    proposed_by: str
    proposed_at: datetime
    status: str
    decided_by: str | None
    decided_at: datetime | None
    decision_note: str | None


UNREADABLE = "(unreadable)"


def _out(row, role: str) -> CorrectionOut:
    try:
        data = decrypt_correction(row)
    except DecryptionError:                              # changed in the database: never guess a value
        security_log.warning("encrypted_value_rejected source=correction table=%s record=%s batch=%s",
                             row["table_name"], row["request_id"], row["batch_id"])
        data = {**dict(row), "old_value": UNREADABLE, "proposed_value": UNREADABLE}
    else:
        for key in ("old_value", "proposed_value"):
            data[key] = mask(row["table_name"], row["field"], data[key], role)
    return CorrectionOut(**{k: data[k] for k in CorrectionOut.model_fields})


def _refuse(request: Request, current: AuthContext, rule: str, action: str) -> HTTPException:
    security_log.warning("sod_violation rule=%s action=%s username=%s route=%s",
                         rule, action, current.username, route_template(request))
    return HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)


def _staging_row(conn: Connection, batch_id: int, table: str, record_id: str):
    """The first raw record with this ID in the batch, sensitive fields decrypted (None if absent)."""
    t = staging_tables[table]
    row = conn.execute(select(t).where(t.c.batch_id == batch_id, t.c[PRIMARY_KEY[table]] == record_id)
                       .order_by(t.c.row_id)).mappings().first()
    if row is None:
        return None
    try:
        return decrypt_row(table, row, "staging", batch_id)
    except DecryptionError:
        raise unreadable("staging", table, record_id, batch_id) from None


def _check_value(table: str, field: str, value: str) -> None:
    if (table, field) in NUMERIC_FIELDS:
        try:
            float(value)
        except ValueError:
            raise HTTPException(422, f"{field} must be a number") from None
    if (table, field) in DATE_FIELDS:
        try:
            date.fromisoformat(value)
        except ValueError:
            raise HTTPException(422, f"{field} must be a date (YYYY-MM-DD)") from None


@router.post("", response_model=CorrectionOut, status_code=status.HTTP_201_CREATED,
             responses={**NOT_FOUND, **CONFLICT})
def propose(body: Proposal, request: Request, current: AuthContext = Depends(require("corrections:propose")),
            conn: Connection = Depends(get_connection)) -> CorrectionOut:
    """Propose a change. Nothing changes until a different engineer approves it."""
    # Shape of the request first, before anything is looked up
    key = PRIMARY_KEY[body.table]
    if body.action == "update" and (body.field not in RAN_COLUMNS[body.table] or body.field == key):
        raise HTTPException(422, f"field must be one of the non-key fields of {body.table}")
    if body.action == "update" and body.proposed_value is None:
        raise HTTPException(422, "proposed_value is required for an update")
    if body.action == "rename" and (body.table != "sites" or not body.proposed_value):
        raise HTTPException(422, "rename applies to sites and needs the new site_id as proposed_value")
    if body.action == "exclude" and (body.field or body.proposed_value):
        raise HTTPException(422, "exclude takes no field or proposed_value")

    if conn.execute(select(load_batch.c.batch_id).where(load_batch.c.batch_id == body.batch_id)).first() is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Dataset not found")
    row = _staging_row(conn, body.batch_id, body.table, body.record_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Record not found in this dataset")

    if body.action == "update":
        if is_sensitive(body.table, body.field) and not can_see_sensitive(current.role):
            raise _refuse(request, current, "sensitive-field", "propose_update")   # cannot see it, cannot set it
        _check_value(body.table, body.field, body.proposed_value)
        field, old_value = body.field, row[body.field]
    elif body.action == "rename":
        if _staging_row(conn, body.batch_id, "sites", body.proposed_value) is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "Another site already uses that ID")
        field, old_value = key, row[key]
    else:                                                   # exclude
        field, old_value = "", None

    if body.issue_id is not None:
        issue = conn.execute(select(validation_issue.c.record_id, validation_issue.c.table_name,
                                    validation_run.c.batch_id)
                             .join(validation_run, validation_run.c.run_id == validation_issue.c.run_id)
                             .where(validation_issue.c.issue_id == body.issue_id)).first()
        if issue is None or (issue.batch_id, issue.table_name, issue.record_id) != \
                (body.batch_id, body.table, body.record_id):
            raise HTTPException(422, "issue_id does not belong to this record")

    duplicate = conn.execute(select(correction_request.c.request_id).where(and_(
        correction_request.c.batch_id == body.batch_id, correction_request.c.table_name == body.table,
        correction_request.c.record_id == body.record_id, correction_request.c.field == field,
        correction_request.c.status == "pending"))).first()
    if duplicate:
        raise HTTPException(status.HTTP_409_CONFLICT, "A pending correction already exists for this record and field")

    values = encrypt_correction({"batch_id": body.batch_id, "table_name": body.table, "record_id": body.record_id,
                                 "field": field, "old_value": old_value, "proposed_value": body.proposed_value})
    request_id = conn.execute(insert(correction_request).values(
        **values, action=body.action, source_reference=body.source_reference, justification=body.justification,
        issue_id=body.issue_id, proposed_by=current.username,
    ).returning(correction_request.c.request_id)).scalar_one()
    conn.commit()
    security_log.info("correction_proposed id=%s action=%s table=%s username=%s",
                      request_id, body.action, body.table, current.username)
    return _out(_get(conn, request_id, current), current.role)


def _get(conn: Connection, request_id: int, current: AuthContext):
    """Fetch a request the current user may see; otherwise 404 (no hint that it exists)."""
    query = select(correction_request).where(correction_request.c.request_id == request_id)
    if current.role == ANALYST:
        query = query.where(correction_request.c.proposed_by == current.username)   # own requests only
    row = conn.execute(query).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Correction not found")
    return row


@router.get("", response_model=list[CorrectionOut])
def list_corrections(status_filter: Literal["pending", "approved", "rejected"] | None = Query(None, alias="status"),
                     batch_id: int | None = Query(None, gt=0, le=MAX_ID),
                     limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                     current: AuthContext = Depends(require("corrections:read")),
                     conn: Connection = Depends(get_connection)) -> list[CorrectionOut]:
    """Correction requests, newest first. Data Analysts see only their own."""
    query = select(correction_request)
    if current.role == ANALYST:
        query = query.where(correction_request.c.proposed_by == current.username)
    if status_filter:
        query = query.where(correction_request.c.status == status_filter)
    if batch_id:
        query = query.where(correction_request.c.batch_id == batch_id)
    rows = conn.execute(query.order_by(correction_request.c.request_id.desc()).limit(limit).offset(offset)).mappings()
    return [_out(row, current.role) for row in rows]


@router.get("/counts", response_model=CorrectionCounts)
def count_corrections(batch_id: int = Query(gt=0, le=MAX_ID),
                      current: AuthContext = Depends(require("corrections:read")),
                      conn: Connection = Depends(get_connection)) -> CorrectionCounts:
    """How many correction requests one upload has, by status, whoever proposed them. Numbers only: a Data
    Analyst still reads only their own requests, but the upload's workflow step is the same for every role."""
    rows = conn.execute(select(correction_request.c.status, func.count())
                        .where(correction_request.c.batch_id == batch_id)
                        .group_by(correction_request.c.status)).all()
    counts = {"pending": 0, "approved": 0, "rejected": 0} | {status_: n for status_, n in rows}
    return CorrectionCounts(**counts)


@router.get("/{request_id}", response_model=CorrectionOut, responses=NOT_FOUND)
def get_correction(request_id: Id, current: AuthContext = Depends(require("corrections:read")),
                   conn: Connection = Depends(get_connection)) -> CorrectionOut:
    return _out(_get(conn, request_id, current), current.role)


def _decide(request_id: int, decision: str, body: Decision, request: Request, current: AuthContext,
            conn: Connection) -> CorrectionOut:
    row = _get(conn, request_id, current)
    if row["proposed_by"] == current.username:
        raise _refuse(request, current, "SoD-1", f"{decision}_own_correction")
    if row["status"] != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"Correction is already {row['status']}")
    if decision == "rejected" and len(body.note.strip()) < 5:
        raise HTTPException(422, "A rejection needs a note explaining why")
    conn.execute(update(correction_request).where(correction_request.c.request_id == request_id).values(
        status=decision, decided_by=current.username, decided_at=datetime.now(timezone.utc),
        decision_note=body.note or None))
    if decision == "approved" and row["issue_id"] is not None:
        conn.execute(update(validation_issue).where(validation_issue.c.issue_id == row["issue_id"])
                     .values(status="Resolved"))
    conn.commit()
    security_log.info("correction_%s id=%s proposer=%s approver=%s",
                      decision, request_id, row["proposed_by"], current.username)
    return _out(_get(conn, request_id, current), current.role)


@router.post("/{request_id}/approve", response_model=CorrectionOut, responses={**NOT_FOUND, **CONFLICT})
def approve(request_id: Id, request: Request, body: Decision = Decision(),
            current: AuthContext = Depends(require("corrections:approve")),
            conn: Connection = Depends(get_connection)) -> CorrectionOut:
    """Approve a correction proposed by someone else (four-eyes rule)."""
    return _decide(request_id, "approved", body, request, current, conn)


@router.post("/{request_id}/reject", response_model=CorrectionOut, responses={**NOT_FOUND, **CONFLICT})
def reject(request_id: Id, body: Decision, request: Request,
           current: AuthContext = Depends(require("corrections:approve")),
           conn: Connection = Depends(get_connection)) -> CorrectionOut:
    """Reject a correction proposed by someone else; a note is required."""
    return _decide(request_id, "rejected", body, request, current, conn)

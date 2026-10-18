"""Integrity seals: create them at publication, check them by sweep and on read (SR-06, TC-07).

Every record that publication writes into core gets a seal (HMAC-SHA256, see
app/sealing.py) in audit.integrity_seal, in the same transaction. A check then
recomputes each record's seal and compares it with the latest stored one:

* verified    - the record is exactly as it was published;
* mismatch    - the record was changed after it was sealed (outside publication), or an
                encrypted field can no longer be decrypted for this record (changed, copied
                from another record, or replaced with clear text);
* unsealed    - the record is in core but was never sealed (inserted outside publication);
* missing     - a sealed record is no longer in core (deleted outside the API);
* unknown_key - sealed with a key this API does not hold (key rotated without migration).

A seal covers the record's CONTENT (sensitive fields decrypted), not the form it
is stored in: encrypting stored records, or later re-encrypting them with a new
data key, leaves their seals valid, while any change to the content is caught.

Security behaviour:
* the key is held only by the API, never by the database (key separation);
* seals and alerts are append-only for the API, and a trigger refuses any change
  or deletion even for an account given more rights by mistake;
* only Admins and Auditors can run a check and read alerts; alerts name the
  record but never contain its values. The scheduled job (app/jobs.py) also runs
  the check every hour, so a change is found even if nobody starts a check;
* every check and every problem is logged.
"""
import logging
from collections import Counter
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel
from sqlalchemy import func, insert, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require, route_template
from app.config import settings
from app.db import get_connection
from app.field_crypto import DecryptionError, decrypt_row
from app.params import MAX_ID, MAX_OFFSET
from app.responses import FORBIDDEN, INVALID, UNAUTHORIZED
from app.schema import core_tables, integrity_alert, integrity_check, integrity_seal
from app.sealing import matches, seal
from quality.engine import PRIMARY_KEY

router = APIRouter(prefix="/integrity", tags=["Integrity"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

Status = Literal["verified", "mismatch", "unsealed", "unknown_key"]
AlertKind = Literal["mismatch", "unsealed", "missing", "unknown_key"]


# --------------------------------------------------------------------------- helpers used by other modules

def content(table: str, row) -> dict:
    """What a seal covers: the record as stored, with its sensitive fields decrypted."""
    return decrypt_row(table, row, "core")


def seal_publication(conn: Connection, publication_id: int) -> int:
    """Seal every record the publication wrote, exactly as the database stored it (read back and decrypted)."""
    key, key_id, count = settings.record_signing_key(), settings.record_hmac_key_id, 0
    for name, table in core_tables.items():
        rows = conn.execute(select(table).where(table.c.last_publication_id == publication_id)).mappings().all()
        if rows:
            conn.execute(insert(integrity_seal), [
                {"table_name": name, "record_id": str(row[PRIMARY_KEY[name]]), "publication_id": publication_id,
                 "key_id": key_id, "digest": seal(key, name, content(name, row))} for row in rows])
            count += len(rows)
    return count


def latest_seals(conn: Connection, table: str, record_ids=None) -> dict:
    """{record_id: (key_id, digest)} using each record's most recent seal."""
    query = select(integrity_seal.c.record_id, integrity_seal.c.key_id, integrity_seal.c.digest) \
        .where(integrity_seal.c.table_name == table).order_by(integrity_seal.c.seal_id)
    if record_ids is not None:
        query = query.where(integrity_seal.c.record_id.in_([str(r) for r in record_ids]))
    return {record_id: (key_id, digest) for record_id, key_id, digest in conn.execute(query)}


def record_status(table: str, row, latest) -> Status:
    if latest is None:
        return "unsealed"
    key_id, digest = latest
    if key_id != settings.record_hmac_key_id:
        return "unknown_key"
    try:
        readable = content(table, row)
    except DecryptionError:                  # ciphertext changed, moved from another record, or clear text
        return "mismatch"
    return "verified" if matches(settings.record_signing_key(), table, readable, digest) else "mismatch"


def statuses_on_read(conn: Connection, table: str, rows, current: AuthContext, request) -> dict:
    """Check the records an endpoint is about to return; log any record that was changed."""
    ids = [row[PRIMARY_KEY[table]] for row in rows]
    seals = latest_seals(conn, table, ids)
    found = {str(row[PRIMARY_KEY[table]]): record_status(table, row, seals.get(str(row[PRIMARY_KEY[table]])))
             for row in rows}
    for record_id, state in found.items():
        if state in ("mismatch", "unknown_key"):
            security_log.warning("integrity_alert source=read kind=%s table=%s record=%s username=%s route=%s",
                                 state, table, record_id, current.username, route_template(request))
    return found


# --------------------------------------------------------------------------- API

class CheckOut(BaseModel):
    check_id: int
    started_by: str
    checked_at: datetime
    key_id: str
    records_checked: int
    verified: int
    mismatched: int
    unsealed: int
    missing: int
    unknown_key: int
    clean: bool


class AlertOut(BaseModel):
    alert_id: int
    check_id: int | None
    table_name: str
    record_id: str
    kind: str
    detected_by: str
    detected_at: datetime


class AlertPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AlertOut]


def _check_out(row) -> CheckOut:
    problems = row["mismatched"] + row["unsealed"] + row["missing"] + row["unknown_key"]
    return CheckOut(**{key: row[key] for key in CheckOut.model_fields if key != "clean"}, clean=problems == 0)


def run_check(conn: Connection, started_by: str) -> dict:
    """Recompute the seal of every trusted record, store the check and its alerts, log what was found.

    Used by POST /integrity/verify and by the scheduled job (app/jobs.py).
    """
    counts, alerts = Counter(), []
    for name, table in core_tables.items():
        seals = latest_seals(conn, name)
        seen = set()
        for row in conn.execute(select(table)).mappings():
            record_id = str(row[PRIMARY_KEY[name]])
            seen.add(record_id)
            state = record_status(name, row, seals.get(record_id))
            counts[state] += 1
            if state != "verified":
                alerts.append((name, record_id, state))
        for record_id in sorted(seals.keys() - seen):           # sealed once, now gone
            counts["missing"] += 1
            alerts.append((name, record_id, "missing"))

    check_id = conn.execute(insert(integrity_check).values(
        started_by=started_by, key_id=settings.record_hmac_key_id,
        records_checked=sum(counts[s] for s in ("verified", "mismatch", "unsealed", "unknown_key")),
        verified=counts["verified"], mismatched=counts["mismatch"], unsealed=counts["unsealed"],
        missing=counts["missing"], unknown_key=counts["unknown_key"],
    ).returning(integrity_check.c.check_id)).scalar_one()
    if alerts:
        conn.execute(insert(integrity_alert), [
            {"check_id": check_id, "table_name": t, "record_id": r, "kind": k, "detected_by": started_by}
            for t, r, k in alerts])
    conn.commit()

    security_log.info("integrity_check id=%s checked=%s verified=%s mismatched=%s unsealed=%s missing=%s "
                      "unknown_key=%s username=%s", check_id, sum(counts.values()) - counts["missing"],
                      counts["verified"], counts["mismatch"], counts["unsealed"], counts["missing"],
                      counts["unknown_key"], started_by)
    for kind, number in sorted(Counter(k for _, _, k in alerts).items()):
        first = next(f"{t}:{r}" for t, r, k in alerts if k == kind)
        security_log.warning("integrity_alert source=check check=%s kind=%s count=%s first=%s username=%s",
                             check_id, kind, number, first, started_by)
    return dict(conn.execute(select(integrity_check).where(integrity_check.c.check_id == check_id)).mappings().one())


@router.post("/verify", response_model=CheckOut, status_code=status.HTTP_201_CREATED)
def verify(current: AuthContext = Depends(require("integrity:verify")),
           conn: Connection = Depends(get_connection)) -> CheckOut:
    """Recompute the seal of every trusted record and report anything changed outside publication."""
    return _check_out(run_check(conn, current.username))


@router.get("/checks", response_model=list[CheckOut])
def list_checks(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                current: AuthContext = Depends(require("integrity:read_alerts")),
                conn: Connection = Depends(get_connection)) -> list[CheckOut]:
    """Integrity checks, newest first."""
    rows = conn.execute(select(integrity_check).order_by(integrity_check.c.check_id.desc())
                        .limit(limit).offset(offset)).mappings().all()
    return [_check_out(row) for row in rows]


@router.get("/alerts", response_model=AlertPage)
def list_alerts(check_id: int | None = Query(None, gt=0, le=MAX_ID), kind: AlertKind | None = None,
                table: Literal[tuple(core_tables)] | None = None,
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                current: AuthContext = Depends(require("integrity:read_alerts")),
                conn: Connection = Depends(get_connection)) -> AlertPage:
    """Records that failed an integrity check (newest first; values are never shown)."""
    query = select(integrity_alert)
    if check_id:
        query = query.where(integrity_alert.c.check_id == check_id)
    if kind:
        query = query.where(integrity_alert.c.kind == kind)
    if table:
        query = query.where(integrity_alert.c.table_name == table)
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(integrity_alert.c.alert_id.desc()).limit(limit).offset(offset)).mappings()
    return AlertPage(total=total, limit=limit, offset=offset,
                     items=[AlertOut(**{k: row[k] for k in AlertOut.model_fields}) for row in rows])

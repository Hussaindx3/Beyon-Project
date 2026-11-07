"""Tamper-evident audit log: every security event in a hash chain (SR-07, TC-08, finding F-04).

Every line written to the "ran_security" log (logins, refusals, separation-of-
duties violations, corrections, publications, integrity alerts ...) is also stored
in audit.audit_event. Each event carries the hash of the event before it:

    event_hash = HMAC-SHA256(AUDIT_CHAIN_KEY, prev_hash | time | severity | type | user | message)

so deleting, editing or reordering any event breaks the chain from that point on.
Only the API holds the key, so someone with database access cannot rebuild a
broken chain. Cutting events off the END of the chain leaves it consistent, so
the chain head is "anchored": copied to audit.chain_anchor and to a file on a
separate volume. A later check that cannot find an anchored event reports it.
A line of the anchor file that cannot be read is reported as anchor_file_damaged
with its line number; each anchor is forced to disk (fsync) when written (F-13).

Security behaviour:
* append-only: the API may only add and read events; a trigger refuses changes
  and deletions even for the database superuser (unless it is disabled first);
* events never contain passwords, tokens or data values (the log never does);
* only Admins and Auditors may read events or check the chain;
* if the database cannot be reached, the event still goes to the container log
  and the failure itself is logged (the request is not blocked).
"""
import hashlib
import hmac
import json
import logging
import os
import re
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, insert, select, text
from sqlalchemy.engine import Connection, Engine

from app import anchor_store
from app.auth import AuthContext
from app.authz import require
from app.config import settings
from app.db import get_connection
from app.params import MAX_OFFSET, Id
from app.responses import FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import audit_event, chain_anchor

router = APIRouter(tags=["Audit"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
logger = logging.getLogger("ran_api")              # never "ran_security": that would loop back here
security_log = logging.getLogger("ran_security")

GENESIS = "0" * 64                                 # prev_hash of the very first event
CHAIN_LOCK_ID = 7_310_021                          # PostgreSQL advisory lock: one writer at a time
_chain_lock = threading.Lock()
_inside = threading.local()

# The database the chain is written to (set at start-up; tests point it at their database)
target_engine: Engine | None = None


# --------------------------------------------------------------------------- the chain

def chain_hash(key: bytes, prev_hash: str, occurred_at: datetime, severity: str, event_type: str,
               username: str, message: str) -> str:
    if occurred_at.tzinfo is None:                        # some databases return UTC times without a zone
        occurred_at = occurred_at.replace(tzinfo=timezone.utc)
    fields = json.dumps([prev_hash, occurred_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                         severity, event_type, username, message], separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, fields.encode(), hashlib.sha256).hexdigest()


def _username(message: str) -> str:
    # ":" is allowed only so that "system:jobs" is kept whole; account names can never contain it
    for name in ("username", "actor", "approver"):
        found = re.search(rf"(?:^| ){name}=([A-Za-z0-9_.:-]{{1,50}})", message)
        if found:
            return found.group(1)
    return ""


def append_event(engine: Engine, severity: str, message: str, occurred_at: datetime | None = None) -> None:
    """Add one event at the end of the chain (one writer at a time)."""
    occurred_at = occurred_at or datetime.now(timezone.utc)
    message = message[:2000]
    event_type = message.split(" ", 1)[0][:40] or "event"
    username = _username(message)
    with _chain_lock, engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": CHAIN_LOCK_ID})
        prev = conn.execute(select(audit_event.c.event_hash).order_by(audit_event.c.event_id.desc())
                            .limit(1)).scalar() or GENESIS
        conn.execute(insert(audit_event).values(
            occurred_at=occurred_at, severity=severity, event_type=event_type, username=username,
            message=message, key_id=settings.audit_chain_key_id, prev_hash=prev,
            event_hash=chain_hash(settings.audit_signing_key(), prev, occurred_at, severity, event_type,
                                  username, message)))


class AuditChainHandler(logging.Handler):
    """Copies every security log line into the audit chain."""

    def emit(self, record: logging.LogRecord) -> None:
        engine = target_engine
        if engine is None or getattr(_inside, "busy", False):
            return
        _inside.busy = True
        try:
            append_event(engine, record.levelname, record.getMessage(),
                         datetime.fromtimestamp(record.created, tz=timezone.utc))
        except Exception:                                    # the request must not fail because of the log
            logger.exception("audit_write_failed event=%s", record.getMessage().split(" ", 1)[0][:40])
        finally:
            _inside.busy = False


def verify_chain(conn: Connection, file_anchors: list | None = None) -> dict:
    """Walk the chain from the first event and compare it with every anchor: those in the database and
    those of the anchor file, or `file_anchors` instead of the file (a restored backup is checked against
    the anchor file saved with it, app/restore_check.py)."""
    key = settings.audit_signing_key()
    prev, count, problem, bad_id, hashes = GENESIS, 0, None, None, {}
    for row in conn.execute(select(audit_event).order_by(audit_event.c.event_id)).mappings():
        count += 1
        hashes[row["event_id"]] = row["event_hash"]
        if problem:
            continue                                          # keep counting, report the first break only
        expected = chain_hash(key, prev, row["occurred_at"], row["severity"], row["event_type"],
                              row["username"], row["message"])
        if row["key_id"] != settings.audit_chain_key_id:
            problem, bad_id = "unknown_key", row["event_id"]
        elif row["prev_hash"] != prev:
            problem, bad_id = "link_broken", row["event_id"]   # an event before this one was removed or moved
        elif not hmac.compare_digest(row["event_hash"], expected):
            problem, bad_id = "hash_mismatch", row["event_id"]  # this event was edited
        prev = row["event_hash"]

    anchors = [dict(a) for a in conn.execute(select(chain_anchor.c.last_event_id, chain_anchor.c.last_hash)).mappings()]
    anchors += read_anchor_file() if file_anchors is None else file_anchors
    bad_line = None
    for anchor in anchors:
        if problem:
            break
        if anchor.get("damaged_line"):                     # a damaged file is a finding too (F-13)
            problem, bad_line = "anchor_file_damaged", anchor["damaged_line"]
            break
        found = hashes.get(anchor["last_event_id"])
        if found is None:
            problem, bad_id = "truncated", anchor["last_event_id"]   # an anchored event no longer exists
        elif found != anchor["last_hash"]:
            problem, bad_id = "anchor_mismatch", anchor["last_event_id"]
    last_id = max(hashes) if hashes else None
    return {"events_checked": count, "anchors_checked": len(anchors), "valid": problem is None,
            "problem": problem, "first_bad_event_id": bad_id, "anchor_file_line": bad_line,
            "last_event_id": last_id, "last_hash": hashes.get(last_id) if last_id else None}


def read_anchor_file() -> list:
    """The anchors in the file (or, on the cloud host, in the anchor store: app/anchor_store.py); a line that
    cannot be read is returned as {"damaged_line": its number}."""
    if anchor_store.configured():
        return parse_anchor_lines(anchor_store.read_lines())
    path = Path(settings.audit_anchor_file)
    if not path.exists():
        return []
    return parse_anchor_lines(path.read_text(encoding="utf-8", errors="replace").splitlines())


def parse_anchor_lines(lines) -> list:
    """Anchors from the lines of an anchor file; a line that cannot be read becomes {"damaged_line": n}."""
    anchors = []
    for number, line in enumerate(lines, start=1):
        try:
            item = json.loads(line)
            anchors.append({"last_event_id": int(item["last_event_id"]), "last_hash": str(item["last_hash"])})
        except (ValueError, KeyError, TypeError):
            anchors.append({"damaged_line": number})      # e.g. a line of zero bytes left by a power cut
    return anchors


def write_anchor_file(anchor: dict) -> None:
    line = json.dumps(anchor, default=str, separators=(",", ":"))
    if anchor_store.configured():                                   # the cloud host: no lasting disk there
        anchor_store.write_line(line)
        return
    path = Path(settings.audit_anchor_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:                # append only
        handle.write(line + "\n")
        handle.flush()
        # On the disk before we go on. Without this the line waited in memory, and a power cut on
        # 5 October 2026 left it as 198 zero bytes; every later check failed on it (F-13).
        os.fsync(handle.fileno())


# --------------------------------------------------------------------------- API

class EventOut(BaseModel):
    event_id: int
    occurred_at: datetime
    severity: str
    event_type: str
    username: str
    message: str


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]


class ChainCheckOut(BaseModel):
    valid: bool
    events_checked: int
    anchors_checked: int
    problem: Literal["link_broken", "hash_mismatch", "truncated", "anchor_mismatch", "unknown_key",
                     "anchor_file_damaged"] | None
    first_bad_event_id: int | None
    anchor_file_line: int | None           # the unreadable line of the anchor file (anchor_file_damaged only)
    anchored_event_id: int | None          # the new anchor (only when the chain is valid)


def _events(conn: Connection, query, limit: int, offset: int) -> EventPage:
    total = conn.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = conn.execute(query.order_by(audit_event.c.event_id.desc()).limit(limit).offset(offset)).mappings()
    return EventPage(total=total, limit=limit, offset=offset,
                     items=[EventOut(**{k: row[k] for k in EventOut.model_fields}) for row in rows])


Severity = Literal["INFO", "WARNING", "ERROR", "CRITICAL"]
SEARCH = r"^[A-Za-z0-9_.:=/ -]{2,60}$"            # words of a message; no wildcard, no quote
# A moment written in full ISO 8601 only: a bare number would otherwise be read as a Unix time ("-1" = 1969)
MOMENT = r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?)?$"


def _moment(value: str | None) -> datetime | None:
    """An ISO 8601 moment; one without a zone is UTC."""
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
SUMMARY_DAYS = 90                                 # the summary looks back at most this far


def _filtered(query, event_type=None, username=None, severity=None, since=None, until=None, contains=None):
    if event_type:
        query = query.where(audit_event.c.event_type == event_type)
    if username:
        query = query.where(audit_event.c.username == username)
    if severity:
        query = query.where(audit_event.c.severity == severity)
    if since:
        query = query.where(audit_event.c.occurred_at >= since)
    if until:
        query = query.where(audit_event.c.occurred_at < until)
    if contains:
        query = query.where(audit_event.c.message.contains(contains, autoescape=True))   # % and _ are literal
    return query


@router.get("/audit/events", response_model=EventPage)
def list_events(event_type: str | None = Query(None, pattern=r"^[a-z_]{3,40}$"),
                username: str | None = Query(None, pattern=r"^[A-Za-z0-9_.:-]{1,50}$"),
                severity: Severity | None = None,
                since: str | None = Query(None, pattern=MOMENT, description="From this moment (ISO 8601)"),
                until: str | None = Query(None, pattern=MOMENT, description="Before this moment (ISO 8601)"),
                contains: str | None = Query(None, pattern=SEARCH, description="Words the message contains"),
                limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                current: AuthContext = Depends(require("audit:read")),
                conn: Connection = Depends(get_connection)) -> EventPage:
    """Every security and data event, newest first, filtered by type, user, severity, period and words."""
    try:
        start, end = _moment(since), _moment(until)
    except ValueError:                                         # the right shape but no such moment (2026-13-40)
        raise HTTPException(422, "since and until must be real moments (ISO 8601)") from None
    return _events(conn, _filtered(select(audit_event), event_type, username, severity, start, end, contains),
                   limit, offset)


class DayCount(BaseModel):
    day: str                       # Bahrain calendar day
    events: int
    warnings: int                  # WARNING, ERROR or CRITICAL


class AuditSummary(BaseModel):
    since: datetime
    until: datetime
    total: int
    warnings: int
    users: int
    by_severity: dict[str, int]
    by_type: dict[str, int]        # most frequent first
    by_day: list[DayCount]


BAHRAIN = timezone(timedelta(hours=3))


@router.get("/audit/summary", response_model=AuditSummary)
def audit_summary(days: int = Query(7, ge=1, le=SUMMARY_DAYS),
                  current: AuthContext = Depends(require("audit:read")),
                  conn: Connection = Depends(get_connection)) -> AuditSummary:
    """The audit log of the last `days` days in counts: by severity, by event type and by Bahrain day."""
    until = datetime.now(timezone.utc)
    since = until - timedelta(days=days)
    rows = conn.execute(select(audit_event.c.occurred_at, audit_event.c.severity, audit_event.c.event_type,
                               audit_event.c.username).where(audit_event.c.occurred_at >= since)).all()
    days_seen, warned = Counter(), Counter()
    for occurred_at, severity, _, _ in rows:
        moment = occurred_at if occurred_at.tzinfo else occurred_at.replace(tzinfo=timezone.utc)
        day = moment.astimezone(BAHRAIN).date().isoformat()
        days_seen[day] += 1
        warned[day] += severity != "INFO"
    first = since.astimezone(BAHRAIN).date()
    calendar = [(first + timedelta(days=n)).isoformat() for n in range((until.astimezone(BAHRAIN).date()
                                                                        - first).days + 1)]
    return AuditSummary(
        since=since, until=until, total=len(rows), warnings=sum(1 for r in rows if r[1] != "INFO"),
        users=len({r[3] for r in rows if r[3]}), by_severity=dict(Counter(r[1] for r in rows)),
        by_type=dict(Counter(r[2] for r in rows).most_common()),
        by_day=[DayCount(day=d, events=days_seen[d], warnings=warned[d]) for d in calendar])


class EventLink(EventOut):
    key_id: str
    prev_hash: str
    event_hash: str
    previous_event_id: int | None
    link: Literal["intact", "broken", "unknown_key"]   # this event's own seal and its link to the one before


@router.get("/audit/events/{event_id}", response_model=EventLink, responses=NOT_FOUND)
def event_link(event_id: Id, current: AuthContext = Depends(require("audit:read")),
               conn: Connection = Depends(get_connection)) -> EventLink:
    """One event with its place in the chain: its hash is recomputed with the chain key and compared, and its
    prev_hash with the hash of the event before it. "broken" means this event or its link was changed; the full
    check (POST /audit/verify-chain) finds where the chain breaks."""
    row = conn.execute(select(audit_event).where(audit_event.c.event_id == event_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found")
    before = conn.execute(select(audit_event.c.event_id, audit_event.c.event_hash)
                          .where(audit_event.c.event_id < event_id)
                          .order_by(audit_event.c.event_id.desc()).limit(1)).first()
    if row["key_id"] != settings.audit_chain_key_id:
        link = "unknown_key"
    else:
        own = chain_hash(settings.audit_signing_key(), row["prev_hash"], row["occurred_at"], row["severity"],
                         row["event_type"], row["username"], row["message"])
        expected_prev = before.event_hash if before else GENESIS
        link = "intact" if hmac.compare_digest(own, row["event_hash"]) and row["prev_hash"] == expected_prev \
            else "broken"
    return EventLink(**{k: row[k] for k in EventOut.model_fields}, key_id=row["key_id"], prev_hash=row["prev_hash"],
                     event_hash=row["event_hash"], previous_event_id=before.event_id if before else None, link=link)


@router.get("/security/events", response_model=EventPage)
def list_security_events(username: str | None = Query(None, pattern=r"^[A-Za-z0-9_.-]{1,50}$"),
                         limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=MAX_OFFSET),
                         current: AuthContext = Depends(require("security_events:read")),
                         conn: Connection = Depends(get_connection)) -> EventPage:
    """Warnings only: failed logins, lockouts, refused requests, rule violations, integrity alerts."""
    query = select(audit_event).where(audit_event.c.severity.in_(["WARNING", "ERROR", "CRITICAL"]))
    if username:
        query = query.where(audit_event.c.username == username)
    return _events(conn, query, limit, offset)


def verify_and_anchor(conn: Connection, actor: str) -> tuple[dict, int | None]:
    """Check the whole chain; if it is intact, anchor its head (database and anchor file). Logs the result.

    Used by POST /audit/verify-chain and by the scheduled job (app/jobs.py).
    """
    result = verify_chain(conn)
    anchored = None
    if result["valid"] and result["last_event_id"] is not None:
        anchor = {"last_event_id": result["last_event_id"], "last_hash": result["last_hash"],
                  "event_count": result["events_checked"], "anchored_by": actor}
        conn.execute(insert(chain_anchor).values(**anchor))
        conn.commit()
        write_anchor_file({**anchor, "anchored_at": datetime.now(timezone.utc).isoformat()})
        anchored = result["last_event_id"]
        security_log.info("audit_chain_verified events=%s anchors=%s anchored=%s username=%s",
                          result["events_checked"], result["anchors_checked"], anchored, actor)
    else:
        conn.rollback()
        security_log.error("audit_chain_broken problem=%s first_bad_event=%s anchor_file_line=%s events=%s "
                           "username=%s", result["problem"], result["first_bad_event_id"],
                           result["anchor_file_line"], result["events_checked"], actor)
    return result, anchored


@router.post("/audit/verify-chain", response_model=ChainCheckOut, status_code=status.HTTP_201_CREATED)
def check_chain(current: AuthContext = Depends(require("audit:verify_chain")),
                conn: Connection = Depends(get_connection)) -> ChainCheckOut:
    """Check every event and every anchor. If the chain is intact, anchor its current head."""
    result, anchored = verify_and_anchor(conn, current.username)
    return ChainCheckOut(**{k: result[k] for k in ("valid", "events_checked", "anchors_checked", "problem",
                                                   "first_bad_event_id", "anchor_file_line")},
                         anchored_event_id=anchored)

"""Deleting an account (DC-63): an Admin asks, two RAN Engineers approve.

Before this an account could only be disabled. The student asked (22-23 Nov) that an account that is no longer
needed can be deleted for good, "but for the strength of the project only when two RAN Engineers approve".

    POST /admin/users/{id}/delete-request       users:delete           the Admin asks; the account is disabled at once
    GET  /account-deletions                     account_deletions:read the requests, newest first (an engineer:
                                                                       only those waiting for them, DC-64)
    POST /account-deletions/{id}/approve        account_deletions:approve   one of the two approvals
    POST /account-deletions/{id}/refuse         account_deletions:approve   ends the request

Rules (each refused with 403 or 409 and logged):
* an Admin never asks for their own account (SoD-4), and never twice for one account while a request waits;
* an approval or refusal is never by the Admin who asked, nor by the account itself (also a CHECK in the database),
  and one person decides a request once;
* an Admin creates accounts, so an engineer's account made in the last NEW_ACCOUNT_DAYS days does not decide
  (two invented engineers cannot delete anybody), as for the Admin and site sheets (DC-61);
* the second approval deletes the account: it can never sign in, be enabled, unlocked or given a password again.

What "deleted" means here: the account's row stays with users.deleted_at set and an unusable password, so the
tamper-evident audit chain and every record that names the account keep their meaning. Its name may later be given
to a new account (DC-66, the student's decision): the new account has its own ID, its creation names the deleted
account's ID in the audit chain, and the two are told apart by ID and by the time of the deletion. The requests and
decisions are insert-only (migration 0016). Every step is a high-risk (WARNING) event in the audit chain.
"""
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import insert, select, update
from sqlalchemy.engine import Connection

from app.auth import AuthContext, sessions_cutoff
from app.authz import NOT_ALLOWED, require, route_template
from app.db import get_connection
from app.params import Id
from app.permissions import ENGINEER
from app.responses import CONFLICT, FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import account_deletion, account_deletion_decision, users
from app.security import hash_password
from app.site_sheets import NEW_ACCOUNT_DAYS

router = APIRouter(tags=["Administration"], responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

APPROVALS = 2                      # RAN Engineers who must approve before an account is deleted
DELETED = "This account is deleted: it can never be used again"


class Deletion(BaseModel):
    request_id: int
    user_id: int
    username: str
    requested_by: str
    requested_at: datetime
    status: Literal["Waits for approval", "Deleted", "Refused"]
    approvals: int                 # out of APPROVALS
    approved_by: list[str]
    refused_by: str | None
    decided_at: datetime | None    # when it was deleted or refused


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def describe(conn: Connection, request) -> Deletion:
    decisions = conn.execute(select(account_deletion_decision).where(
        account_deletion_decision.c.request_id == request["request_id"])
        .order_by(account_deletion_decision.c.decided_at)).mappings().all()
    approved = [d for d in decisions if d["decision"] == "approved"]
    refused = next((d for d in decisions if d["decision"] == "refused"), None)
    state = "Refused" if refused else "Deleted" if len(approved) >= APPROVALS else "Waits for approval"
    ended = refused or (approved[APPROVALS - 1] if state == "Deleted" else None)
    return Deletion(request_id=request["request_id"], user_id=request["user_id"], username=request["username"],
                    requested_by=request["requested_by"], requested_at=_utc(request["requested_at"]),
                    status=state, approvals=min(len(approved), APPROVALS),
                    approved_by=[d["decided_by"] for d in approved],
                    refused_by=refused["decided_by"] if refused else None,
                    decided_at=_utc(ended["decided_at"]) if ended else None)


def waiting_for(conn: Connection, user_id: int) -> Deletion | None:
    """The request that waits for this account, if any (at most one at a time)."""
    for request in conn.execute(select(account_deletion).where(account_deletion.c.user_id == user_id)
                                .order_by(account_deletion.c.request_id.desc())).mappings():
        found = describe(conn, request)
        if found.status == "Waits for approval":
            return found
    return None


def _refuse(code: int, reason: str, detail: str, **fields) -> HTTPException:
    extra = "".join(f" {key}={value}" for key, value in fields.items())
    security_log.warning("account_deletion_refused reason=%s%s", reason, extra)
    return HTTPException(code, detail)


@router.post("/admin/users/{user_id}/delete-request", response_model=Deletion,
             status_code=status.HTTP_201_CREATED, responses={**NOT_FOUND, **CONFLICT})
def request_deletion(user_id: Id, request: Request, current: AuthContext = Depends(require("users:delete")),
                     conn: Connection = Depends(get_connection)) -> Deletion:
    """Ask to delete an account. It is disabled at once (every session ends) and deleted when two RAN Engineers
    approve. Never the Admin's own account (SoD-4)."""
    target = conn.execute(select(users).where(users.c.user_id == user_id)).mappings().first()
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if user_id == current.user_id:
        security_log.warning("sod_violation rule=SoD-4 action=request_deletion username=%s route=%s",
                             current.username, route_template(request))
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)
    if target["deleted_at"] is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, DELETED)
    if waiting_for(conn, user_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "A deletion of this account already waits for approval")
    request_id = conn.execute(insert(account_deletion).values(
        user_id=user_id, username=target["username"], requested_by=current.username)
        .returning(account_deletion.c.request_id)).scalar_one()
    conn.execute(update(users).where(users.c.user_id == user_id).values(
        is_active=False, tokens_valid_after=sessions_cutoff()))            # disabled now, every session ends
    conn.commit()
    security_log.warning("admin_action action=request_deletion actor=%s target=%s request=%s",
                         current.username, target["username"], request_id)
    return describe(conn, conn.execute(select(account_deletion).where(
        account_deletion.c.request_id == request_id)).mappings().one())


@router.get("/account-deletions", response_model=list[Deletion])
def list_deletions(current: AuthContext = Depends(require("account_deletions:read")),
                   conn: Connection = Depends(get_connection)) -> list[Deletion]:
    """The requests to delete an account, newest first (at most 100). The Admin and the Auditor read every request;
    a RAN Engineer only those that still wait for their own decision (DC-64): who was deleted, refused or asked
    about before is not an engineer's business (least privilege)."""
    rows = conn.execute(select(account_deletion).order_by(account_deletion.c.request_id.desc())
                        .limit(100)).mappings().all()
    found = [describe(conn, row) for row in rows]
    if current.role == ENGINEER:
        found = [d for d in found if waits_for(d, current.username)]
    return found


def waits_for(deletion: Deletion, username: str) -> bool:
    """A request this person may still decide: waiting, not asked by them, not about their own account, and not
    decided by them yet (a refusal ends the request, so only approvals remain to check)."""
    return (deletion.status == "Waits for approval" and username not in deletion.approved_by
            and username not in (deletion.requested_by, deletion.username))


def _decide(conn: Connection, request_id: int, current: AuthContext, decision: str):
    request = conn.execute(select(account_deletion).where(
        account_deletion.c.request_id == request_id)).mappings().first()
    if request is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Request not found")
    if describe(conn, request).status != "Waits for approval":
        raise HTTPException(status.HTTP_409_CONFLICT, "This request is already decided")
    if current.username in (request["requested_by"], request["username"]):
        raise _refuse(status.HTTP_403_FORBIDDEN, "not_second_person",
                      "Neither the Admin who asked nor the account itself decides a deletion",
                      request=request_id, username=current.username)
    made = _utc(conn.execute(select(users.c.created_at).where(users.c.user_id == current.user_id)).scalar())
    if made is None or made > datetime.now(timezone.utc) - timedelta(days=NEW_ACCOUNT_DAYS):
        raise _refuse(status.HTTP_403_FORBIDDEN, "new_account",
                      f"Your account is less than {NEW_ACCOUNT_DAYS} days old: an engineer with an older account "
                      "decides a deletion", request=request_id, username=current.username)
    if conn.execute(select(account_deletion_decision.c.decided_by).where(
            account_deletion_decision.c.request_id == request_id,
            account_deletion_decision.c.decided_by == current.username)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "You have already approved this request: another RAN "
                                                      "Engineer gives the second approval")
    conn.execute(insert(account_deletion_decision).values(
        request_id=request_id, decided_by=current.username, decision=decision,
        requested_by=request["requested_by"], username=request["username"]))
    conn.commit()
    return request


@router.post("/account-deletions/{request_id}/approve", response_model=Deletion,
             responses={**NOT_FOUND, **CONFLICT})
def approve_deletion(request_id: Id, current: AuthContext = Depends(require("account_deletions:approve")),
                     conn: Connection = Depends(get_connection)) -> Deletion:
    """One approval. The second, by another RAN Engineer, deletes the account."""
    request = _decide(conn, request_id, current, "approved")
    found = describe(conn, request)
    security_log.warning("account_deletion action=approve actor=%s target=%s request=%s approvals=%s",
                         current.username, request["username"], request_id, found.approvals)
    if found.status == "Deleted":
        conn.execute(update(users).where(users.c.user_id == request["user_id"]).values(
            deleted_at=datetime.now(timezone.utc), is_active=False, tokens_valid_after=sessions_cutoff(),
            password_hash=hash_password(secrets.token_urlsafe(32)),      # unusable: nobody ever knows it
            must_change_password=False, temp_password_expires_at=None, failed_attempts=0, locked_until=None))
        conn.commit()
        security_log.warning("account_deleted actor=%s target=%s request=%s requested_by=%s approved_by=%s",
                             current.username, request["username"], request_id, request["requested_by"],
                             ",".join(found.approved_by))
    return found


@router.post("/account-deletions/{request_id}/refuse", response_model=Deletion,
             responses={**NOT_FOUND, **CONFLICT})
def refuse_deletion(request_id: Id, current: AuthContext = Depends(require("account_deletions:approve")),
                    conn: Connection = Depends(get_connection)) -> Deletion:
    """End the request without deleting. The account stays disabled; the Admin may enable it again."""
    request = _decide(conn, request_id, current, "refused")
    security_log.warning("account_deletion action=refuse actor=%s target=%s request=%s",
                         current.username, request["username"], request_id)
    return describe(conn, request)

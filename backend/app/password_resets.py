""""Forgot your password?" (DC-68): a person asks on the sign-in page, an Admin answers in person.

The student asked (6 Dec) for a way back in for someone who forgot their password. The lab sends no e-mail and a
password is never shown on a screen nor sent by e-mail or chat, so the sign-in page only TELLS the Admins:

    POST /auth/forgot-password                     anyone (no sign-in)   ask; always the same answer (202)
    GET  /admin/password-resets                    users:manage          the requests, newest first
    POST /admin/password-resets/{id}/dismiss       users:manage          close a request without a new password

The Admin checks it is really that person (face to face, or a phone number already known), then gives a new
temporary password with the lab server's command `python -m app.users reset` (or POST /admin/users/{id}/
reset-password): that closes the account's waiting request by itself (app/users.py close_resets).

Rules:
* the answer is the same whether the name exists, is disabled, already waits or is new, so the page tells nobody
  which accounts exist (as the sign-in's one error message, F-05);
* a request changes nothing on the account: no lock, no password, no session ends, so a stranger who types
  someone's name can only make an Admin look, never lock that person out;
* one waiting request per account; a disabled or deleted account gets none (an Admin turned it off on purpose);
* the requests per client address are limited (FORGOT_PASSWORD_RATE_LIMIT, 5 an hour), as the sign-in's;
* an Admin never closes a request about their own account (SoD-4): another Admin does;
* the requests and their ends are insert-only (migration 0018), and every step is in the audit chain.
"""
import logging
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import NOT_ALLOWED, require, route_template
from app.db import get_connection
from app.params import Id
from app.ratelimit import forgot_password_limit, limiter
from app.responses import CONFLICT, FORBIDDEN, INVALID, NOT_FOUND, RATE_LIMITED, UNAUTHORIZED
from app.schema import password_reset_outcome, password_reset_request
from app.users import close_resets, live_account, waiting_resets

public = APIRouter(prefix="/auth", tags=["Authentication"])
router = APIRouter(prefix="/admin/password-resets", tags=["Administration"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

ANSWER = ("If this account exists and is active, the Admins have been told. An Admin will give you a temporary "
          "password in person. Nobody will ever ask for your password by e-mail, chat or phone.")
STATUS = {None: "Waiting", "reset": "Password given", "dismissed": "Dismissed"}


class ForgotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")


class ForgotAnswer(BaseModel):
    detail: str


class ResetRequest(BaseModel):
    request_id: int
    user_id: int
    username: str
    requested_at: datetime
    status: Literal["Waiting", "Password given", "Dismissed"]
    closed_by: str | None
    closed_at: datetime | None


@public.post("/forgot-password", response_model=ForgotAnswer, status_code=status.HTTP_202_ACCEPTED,
             responses={**INVALID, **RATE_LIMITED})
@limiter.limit(forgot_password_limit)
def forgot_password(request: Request, body: ForgotRequest,
                    conn: Connection = Depends(get_connection)) -> ForgotAnswer:
    """Tell the Admins that this account's owner forgot the password. The same answer in every case."""
    account = live_account(conn, body.username)                     # never a deleted account (DC-66)
    if account is None or not account["is_active"]:
        reason = "unknown_user" if account is None else "disabled_account"
        security_log.warning("password_reset_request_ignored reason=%s username=%s", reason, body.username)
    elif waiting_resets(conn, account["user_id"]):
        security_log.warning("password_reset_request_ignored reason=already_waiting username=%s", body.username)
    else:
        request_id = conn.execute(insert(password_reset_request).values(
            user_id=account["user_id"], username=account["username"])
            .returning(password_reset_request.c.request_id)).scalar_one()
        conn.commit()
        security_log.warning("password_reset_requested username=%s request_id=%s", account["username"], request_id)
    return ForgotAnswer(detail=ANSWER)


def _rows(conn: Connection, request_id: int | None = None) -> list[ResetRequest]:
    query = (select(password_reset_request, password_reset_outcome.c.outcome, password_reset_outcome.c.decided_by,
                    password_reset_outcome.c.decided_at)
             .select_from(password_reset_request.outerjoin(
                 password_reset_outcome,
                 password_reset_outcome.c.request_id == password_reset_request.c.request_id))
             .order_by(password_reset_request.c.request_id.desc()))
    if request_id is not None:
        query = query.where(password_reset_request.c.request_id == request_id)
    return [ResetRequest(request_id=r["request_id"], user_id=r["user_id"], username=r["username"],
                         requested_at=r["requested_at"], status=STATUS[r["outcome"]], closed_by=r["decided_by"],
                         closed_at=r["decided_at"])
            for r in conn.execute(query.limit(200)).mappings().all()]


@router.get("", response_model=list[ResetRequest])
def list_requests(current: AuthContext = Depends(require("users:manage")),
                  conn: Connection = Depends(get_connection)) -> list[ResetRequest]:
    """The "Forgot your password?" requests, newest first (the latest 200)."""
    return _rows(conn)


@router.post("/{request_id}/dismiss", response_model=ResetRequest, responses={**NOT_FOUND, **CONFLICT})
def dismiss(request_id: Id, request: Request, current: AuthContext = Depends(require("users:manage")),
            conn: Connection = Depends(get_connection)) -> ResetRequest:
    """Close a waiting request without giving a password (for example, the person had not asked)."""
    found = _rows(conn, request_id)
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Request not found")
    asked = found[0]
    if asked.user_id == current.user_id:                            # SoD-4: another Admin decides
        security_log.warning("sod_violation rule=SoD-4 action=dismiss_password_reset username=%s route=%s",
                             current.username, route_template(request))
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)
    if asked.status != "Waiting":
        raise HTTPException(status.HTTP_409_CONFLICT, f"This request is already closed ({asked.status})")
    close_resets(conn, asked.user_id, current.username, outcome="dismissed")
    conn.commit()
    security_log.warning("admin_action action=dismiss_password_reset actor=%s target=%s request_id=%s",
                         current.username, asked.username, request_id)
    return _rows(conn, request_id)[0]

"""RAN Guard reports: blocked files from employees' computers reach the audit chain (Oct 2026).

RAN Guard (backend/guard, docs/cyber_tools_plan.md) scans files on a computer before they open.
When it blocks a file, or warns about one, it reports here. The report becomes an event in the
tamper-evident audit chain, so Admins and Auditors see every computer in one place
(GET /audit/events?event_type=guard_file_blocked, and the dashboard).

* POST /guard/devices        - an Admin enrols a computer and receives its device token ONCE
                               (permission users:manage: computers are managed like accounts);
* POST /guard/devices/revoke - an Admin revokes a device token (a lost or retired computer);
* POST /guard/reports        - a computer reports a blocked or suspicious file (device token).

Security behaviour:
* a device token is a signed token for its own audience ("ran-guard-device"): it can only send
  reports. Every user endpoint refuses it (wrong audience), and this endpoint refuses user tokens;
* the token is shown once and never stored; only its ID is kept, when it is revoked;
* a report holds the fingerprint (SHA-256), the real type, the extension, the verdict and reason
  codes, never the file name or its content (the name can be personal data: Bahrain PDPL);
* every field is a closed list or a strict pattern, so no free text from a computer reaches the log;
* reports are rate-limited per client, so a stolen token cannot flood the audit chain.
"""
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from app.auth import AuthContext
from app.authz import require
from app.config import settings
from app.db import get_connection
from app.ratelimit import limiter
from app.responses import FORBIDDEN, INVALID, RATE_LIMITED, UNAUTHORIZED
from app.schema import revoked_tokens
from app.security import JWT_ALGORITHM, JWT_ISSUER

router = APIRouter(prefix="/guard", tags=["RAN Guard"])
security_log = logging.getLogger("ran_security")
bearer = HTTPBearer(auto_error=False)

DEVICE_AUDIENCE = "ran-guard-device"       # never the user audience: the two tokens cannot be swapped
DEVICE_SCOPE = "guard:report"
DEVICE_TOKEN_DAYS = 180
REPORT_LIMIT = "60/minute"
DEVICE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$"
DEVICE_NAME = re.compile(DEVICE_PATTERN)

Kind = Literal["zip", "ole", "exe", "pdf", "rtf", "png", "jpeg", "gif", "archive", "text", "empty", "unknown"]
Reason = Literal["disguised_program", "program", "macros", "damaged_office", "malware",
                 "antivirus_unavailable", "other",
                 # content rules (backend/guard/rules/workbook.yar)
                 "excel4_macros", "dde_link", "unc_link", "external_link", "embedded_object", "activex",
                 "content_unchecked",
                 # links inside a file, judged without opening them (guard/officelinks.py, quality/links.py)
                 "dangerous_link", "link_to_check",
                 # any file type (DC-51, RAN Guard 1.5.0): scripts and installers by name, what an archive holds,
                 # and what a PDF could do (guard/documents.py)
                 "runs_code", "program_inside", "archive_unchecked", "pdf_launch", "pdf_javascript",
                 "pdf_encrypted", "pdf_unchecked",
                 # the user opened a blocked file anyway after confirming (DC-52, guard/window.py)
                 "user_override"]


class DeviceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str = Field(pattern=DEVICE_PATTERN, description="Computer name, for example BTC-LT-0412")


class DeviceToken(BaseModel):
    device: str
    token: str = Field(description="Shown once: give it to RAN Guard on that computer, never store it elsewhere")
    token_id: str
    expires_at: datetime


class RevokeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    kind: Kind
    extension: str = Field("", pattern=r"^(\.[a-z0-9]{1,10})?$")
    verdict: Literal["BLOCKED", "WARNING"]
    reasons: list[Reason] = Field(min_length=1, max_length=8)


class ReportOut(BaseModel):
    recorded: bool


def _refuse(reason: str, device: str = "-") -> HTTPException:
    security_log.warning("guard_report_rejected reason=%s device=%s", reason, device)
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired device token",
                         headers={"WWW-Authenticate": "Bearer"})


def device_from_token(credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
                      conn: Connection = Depends(get_connection)) -> str:
    """The computer a report comes from: a valid, unrevoked device token, never a user token."""
    if credentials is None:
        raise _refuse("no_token")
    try:
        claims = jwt.decode(credentials.credentials, settings.jwt_signing_key(), algorithms=[JWT_ALGORITHM],
                            issuer=JWT_ISSUER, audience=DEVICE_AUDIENCE,
                            options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]})
    except jwt.InvalidTokenError as error:
        raise _refuse(type(error).__name__)
    device = str(claims.get("device", ""))
    if claims.get("scope") != DEVICE_SCOPE or not DEVICE_NAME.match(device):
        raise _refuse("wrong_scope")
    if conn.execute(select(revoked_tokens.c.jti).where(revoked_tokens.c.jti == claims["jti"])).first():
        raise _refuse("revoked", device)
    return device


@router.post("/devices", response_model=DeviceToken, status_code=status.HTTP_201_CREATED,
             responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
def enrol_device(body: DeviceIn, current: AuthContext = Depends(require("users:manage"))) -> DeviceToken:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=DEVICE_TOKEN_DAYS)
    token_id = str(uuid.uuid4())
    claims = {"sub": f"guard:{body.device}", "device": body.device, "scope": DEVICE_SCOPE, "iat": now,
              "exp": expires_at, "jti": token_id, "iss": JWT_ISSUER, "aud": DEVICE_AUDIENCE}
    token = jwt.encode(claims, settings.jwt_signing_key(), algorithm=JWT_ALGORITHM)
    security_log.info("guard_device_enrolled device=%s token_id=%s expires=%s actor=%s",
                      body.device, token_id, expires_at.date().isoformat(), current.username)
    return DeviceToken(device=body.device, token=token, token_id=token_id, expires_at=expires_at)


@router.post("/devices/revoke", status_code=status.HTTP_204_NO_CONTENT,
             responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
def revoke_device(body: RevokeIn, current: AuthContext = Depends(require("users:manage")),
                  conn: Connection = Depends(get_connection)) -> None:
    """The token stops working at once. The revocation row records the Admin who revoked it and is
    forgotten after the longest possible token lifetime (like logged-out user tokens)."""
    if not conn.execute(select(revoked_tokens.c.jti).where(revoked_tokens.c.jti == body.token_id)).first():
        conn.execute(insert(revoked_tokens).values(
            jti=body.token_id, user_id=current.user_id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=DEVICE_TOKEN_DAYS)))
        conn.commit()
    security_log.info("guard_device_revoked token_id=%s actor=%s", body.token_id, current.username)


@router.post("/reports", response_model=ReportOut, status_code=status.HTTP_202_ACCEPTED,
             responses={**UNAUTHORIZED, **INVALID, **RATE_LIMITED})
@limiter.limit(REPORT_LIMIT)
def report(request: Request, body: ReportIn, device: str = Depends(device_from_token)) -> ReportOut:
    blocked = body.verdict == "BLOCKED"
    security_log.log(logging.WARNING if blocked else logging.INFO,
                     "%s device=%s kind=%s ext=%s reasons=%s sha256=%s username=guard:%s",
                     "guard_file_blocked" if blocked else "guard_file_warning", device, body.kind,
                     body.extension or "-", ",".join(sorted(set(body.reasons))), body.sha256, device)
    return ReportOut(recorded=True)

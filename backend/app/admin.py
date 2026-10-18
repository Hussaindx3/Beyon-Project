"""Account administration (Admin role only).

Every action here is a high-risk security event and is logged with who did it
and to whom. Separation of duties (SoD-4): an admin can never change their own
role or disable their own account, so one person cannot quietly raise or hide
their own access.

Any password an admin sets or receives is temporary (threat model F-09): the
user must replace it at first sign-in, within TEMP_PASSWORD_HOURS, so the admin
never knows a password that is still in use.

The very first Admin is created from the command line (python -m app.users).
"""
import logging
import secrets
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.engine import Connection

from app.auth import AuthContext, sessions_cutoff
from app.authz import NOT_ALLOWED, require, route_template
from app.db import get_connection
from app.params import Id
from app.responses import CONFLICT, FORBIDDEN, INVALID, NOT_FOUND, UNAUTHORIZED
from app.schema import ROLES, users
from app.security import hash_password, password_problems
from app.users import create_user, temporary_password_expiry

router = APIRouter(prefix="/admin", tags=["Administration"],
                   responses={**UNAUTHORIZED, **FORBIDDEN, **INVALID})
security_log = logging.getLogger("ran_security")

USERNAME = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")   # stops "mass assignment" of fields like is_active


def _known_role(value: str) -> str:
    if value not in ROLES:
        raise ValueError("unknown role")
    return value


RoleName = Annotated[str, AfterValidator(_known_role)]


class NewUser(_Strict):
    username: str = USERNAME
    role: RoleName
    password: str = Field(min_length=1, max_length=128)


class RoleChange(_Strict):
    role: RoleName


class TemporaryPassword(BaseModel):
    user_id: int
    username: str
    temporary_password: str
    expires_at: datetime            # after this the temporary password no longer signs in


class UserSummary(BaseModel):
    user_id: int
    username: str
    role: str
    is_active: bool
    locked: bool
    must_change_password: bool


def _summary(row) -> UserSummary:
    locked_until = row["locked_until"]
    if locked_until is not None and locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return UserSummary(user_id=row["user_id"], username=row["username"], role=row["role"],
                       is_active=row["is_active"],
                       locked=bool(locked_until and locked_until > datetime.now(timezone.utc)),
                       must_change_password=row["must_change_password"])


def _get_user(conn: Connection, user_id: int):
    row = conn.execute(select(users).where(users.c.user_id == user_id)).mappings().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return row


def _not_self(request: Request, current: AuthContext, target_id: int, action: str) -> None:
    """SoD-4: admins cannot act on their own account."""
    if target_id == current.user_id:
        security_log.warning("sod_violation rule=SoD-4 action=%s username=%s route=%s",
                             action, current.username, route_template(request))
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)


def _audit(action: str, actor: str, target: str, **details) -> None:
    extra = "".join(f" {key}={str(value).replace(' ', '_')}" for key, value in details.items())
    security_log.warning("admin_action action=%s actor=%s target=%s%s", action, actor, target, extra)


@router.get("/users", response_model=list[UserSummary])
def list_users(current: AuthContext = Depends(require("users:manage")),
               conn: Connection = Depends(get_connection)) -> list[UserSummary]:
    rows = conn.execute(select(users).order_by(users.c.user_id)).mappings().all()
    return [_summary(row) for row in rows]   # password hashes are never returned


@router.post("/users", response_model=UserSummary, status_code=status.HTTP_201_CREATED, responses=CONFLICT)
def add_user(body: NewUser, current: AuthContext = Depends(require("users:manage")),
             conn: Connection = Depends(get_connection)) -> UserSummary:
    """Create an account. The password is temporary: the user must change it at first sign-in."""
    problems = password_problems(body.password, body.username)
    if problems:
        raise HTTPException(422,
                            "Password does not meet the policy: " + "; ".join(problems))
    if conn.execute(select(users.c.user_id).where(users.c.username == body.username)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "User already exists")
    user_id = create_user(conn, body.username, body.role, body.password, temporary=True)
    _audit("create_user", current.username, body.username, role=body.role)
    return _summary(_get_user(conn, user_id))


@router.patch("/users/{user_id}/role", response_model=UserSummary, responses=NOT_FOUND)
def change_role(user_id: Id, body: RoleChange, request: Request,
                current: AuthContext = Depends(require("users:change_role")),
                conn: Connection = Depends(get_connection)) -> UserSummary:
    _not_self(request, current, user_id, "change_role")
    target = _get_user(conn, user_id)
    if target["role"] != body.role:
        conn.execute(update(users).where(users.c.user_id == user_id).values(role=body.role))
        conn.commit()
        _audit("change_role", current.username, target["username"],
               old_role=target["role"], new_role=body.role)
    return _summary(_get_user(conn, user_id))


def _set_flags(conn: Connection, user_id: int, **values) -> UserSummary:
    conn.execute(update(users).where(users.c.user_id == user_id).values(**values))
    conn.commit()
    return _summary(_get_user(conn, user_id))


@router.post("/users/{user_id}/disable", response_model=UserSummary, responses=NOT_FOUND)
def disable_user(user_id: Id, request: Request,
                 current: AuthContext = Depends(require("users:manage")),
                 conn: Connection = Depends(get_connection)) -> UserSummary:
    _not_self(request, current, user_id, "disable_user")
    target = _get_user(conn, user_id)
    result = _set_flags(conn, user_id, is_active=False)   # existing tokens stop working at once
    _audit("disable_user", current.username, target["username"])
    return result


@router.post("/users/{user_id}/enable", response_model=UserSummary, responses=NOT_FOUND)
def enable_user(user_id: Id, current: AuthContext = Depends(require("users:manage")),
                conn: Connection = Depends(get_connection)) -> UserSummary:
    target = _get_user(conn, user_id)
    result = _set_flags(conn, user_id, is_active=True)
    _audit("enable_user", current.username, target["username"])
    return result


@router.post("/users/{user_id}/unlock", response_model=UserSummary, responses=NOT_FOUND)
def unlock_user(user_id: Id, current: AuthContext = Depends(require("users:manage")),
                conn: Connection = Depends(get_connection)) -> UserSummary:
    target = _get_user(conn, user_id)
    result = _set_flags(conn, user_id, failed_attempts=0, locked_until=None)
    _audit("unlock_user", current.username, target["username"])
    return result


@router.post("/users/{user_id}/reset-password", response_model=TemporaryPassword, responses=NOT_FOUND)
def reset_password(user_id: Id, request: Request, response: Response,
                   current: AuthContext = Depends(require("users:manage")),
                   conn: Connection = Depends(get_connection)) -> TemporaryPassword:
    """Give a user a new random password (shown once), unlock the account and end all their sessions.

    The password is temporary: until the user chooses their own with POST /auth/change-password,
    every other endpoint refuses them, and after `expires_at` it no longer signs in.
    """
    _not_self(request, current, user_id, "reset_password")   # admins change their own password themselves
    target = _get_user(conn, user_id)
    temporary = secrets.token_urlsafe(18)                     # 24 random characters, never logged
    expires_at = temporary_password_expiry()
    conn.execute(update(users).where(users.c.user_id == user_id).values(
        password_hash=hash_password(temporary), failed_attempts=0, locked_until=None,
        tokens_valid_after=sessions_cutoff(), must_change_password=True, temp_password_expires_at=expires_at))
    conn.commit()
    _audit("reset_password", current.username, target["username"])
    response.headers["Cache-Control"] = "no-store"            # browsers and proxies must not keep the password
    return TemporaryPassword(user_id=user_id, username=target["username"], temporary_password=temporary,
                             expires_at=expires_at)

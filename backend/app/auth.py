"""Login, logout and "who am I" endpoints.

Security behaviour:
* one generic error for every failed login (wrong user, wrong password, locked or
  disabled account), so attackers cannot tell which usernames exist;
* the same Argon2id work is done even for unknown usernames (no timing difference);
* after 5 failed attempts the account is locked for 15 minutes;
* every request re-checks the user in the database, so a disabled account or a
  changed role takes effect immediately, not when the token expires;
* logout revokes the token (its ID is stored and refused from then on);
* login is rate-limited per client address (HTTP 429), on top of the lockout;
* changing a password signs the user out everywhere (older tokens are refused);
* a temporary password (set by an admin or generated) only lets the user change
  it: every other endpoint answers 403 until they do, and after
  TEMP_PASSWORD_HOURS it no longer signs in at all (threat model F-09).
"""
import logging
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Connection

from app.config import settings
from app.db import get_connection
from app.permissions import permissions_for
from app.ratelimit import limiter, login_limit
from app.responses import INVALID, RATE_LIMITED, UNAUTHORIZED
from app.schema import revoked_tokens, users
from app.security import (DUMMY_HASH, create_access_token, decode_access_token, hash_password,
                          password_problems, verify_password)

router = APIRouter(prefix="/auth", tags=["Authentication"])
security_log = logging.getLogger("ran_security")
bearer = HTTPBearer(auto_error=False)

INVALID_LOGIN = "Invalid username or password"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")   # unknown fields are rejected, not silently ignored

    username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=1, max_length=128)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    password_change_required: bool = False   # true: call /auth/change-password before anything else


class CurrentUser(BaseModel):
    user_id: int
    username: str
    role: str


class MeResponse(CurrentUser):
    permissions: list[str]
    must_change_password: bool = False


class AuthContext(CurrentUser):
    """The logged-in user plus details of the token used for this request."""
    jti: str
    expires_at: datetime
    must_change_password: bool = False


def _utc(value):
    """Make a database timestamp timezone-aware (some databases drop the zone)."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def sessions_cutoff() -> datetime:
    """Now, rounded down to the second (token "iat" times are whole seconds)."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


@router.post("/login", response_model=TokenResponse, responses={**UNAUTHORIZED, **INVALID, **RATE_LIMITED})
@limiter.limit(login_limit)
def login(request: Request, body: LoginRequest, conn: Connection = Depends(get_connection)) -> TokenResponse:
    now = datetime.now(timezone.utc)
    user = conn.execute(select(users).where(users.c.username == body.username,
                                            users.c.deleted_at.is_(None))).mappings().first()   # DC-66

    if user is None:
        verify_password(DUMMY_HASH, body.password)   # same work as a real check
        security_log.warning("login_failed reason=unknown_user username=%s", body.username)
        raise _unauthorized(INVALID_LOGIN)

    locked_until = _utc(user["locked_until"])
    if locked_until and locked_until > now:
        verify_password(DUMMY_HASH, body.password)
        security_log.warning("login_failed reason=account_locked username=%s", body.username)
        raise _unauthorized(INVALID_LOGIN)

    if not verify_password(user["password_hash"], body.password) or not user["is_active"]:
        attempts = user["failed_attempts"] + 1
        values = {"failed_attempts": attempts}
        if attempts >= settings.lockout_threshold:
            values = {"failed_attempts": 0,
                      "locked_until": now + timedelta(minutes=settings.lockout_minutes)}
            security_log.warning("account_locked username=%s minutes=%s", body.username, settings.lockout_minutes)
        conn.execute(update(users).where(users.c.user_id == user["user_id"]).values(**values))
        conn.commit()                                   # keep the counter even though we refuse the login
        reason = "wrong_password" if user["is_active"] else "disabled_account"
        security_log.warning("login_failed reason=%s username=%s attempt=%s", reason, body.username, attempts)
        raise _unauthorized(INVALID_LOGIN)

    temp_expires = _utc(user["temp_password_expires_at"])
    if user["must_change_password"] and temp_expires is not None and temp_expires <= now:
        # Right password, but it was temporary and nobody replaced it in time: an admin must reset it
        security_log.warning("login_failed reason=temporary_password_expired username=%s", body.username)
        raise _unauthorized(INVALID_LOGIN)

    conn.execute(update(users).where(users.c.user_id == user["user_id"])
                 .values(failed_attempts=0, locked_until=None))
    conn.commit()
    token, _, _ = create_access_token(user["user_id"], user["username"], user["role"])
    change_required = bool(user["must_change_password"])
    security_log.info("login_success username=%s role=%s password_change_required=%s",
                      user["username"], user["role"], str(change_required).lower())
    return TokenResponse(access_token=token, expires_in=settings.jwt_expire_minutes * 60,
                         password_change_required=change_required)


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer),
                     conn: Connection = Depends(get_connection)) -> AuthContext:
    """Dependency that protects an endpoint: valid, unrevoked token of an active user."""
    if credentials is None:
        raise _unauthorized("Not authenticated")
    try:
        claims = decode_access_token(credentials.credentials)
    except jwt.InvalidTokenError as error:
        security_log.warning("token_rejected reason=%s", type(error).__name__)
        raise _unauthorized("Invalid or expired token")

    revoked = conn.execute(select(revoked_tokens.c.jti).where(revoked_tokens.c.jti == claims["jti"])).first()
    user = conn.execute(select(users).where(users.c.user_id == int(claims["sub"]))).mappings().first()
    cutoff = _utc(user["tokens_valid_after"]) if user is not None else None
    if revoked or user is None or not user["is_active"] or (cutoff and claims["iat"] < cutoff.timestamp()):
        reason = ("revoked" if revoked else "inactive_user" if user is None or not user["is_active"]
                  else "session_invalidated")
        security_log.warning("token_rejected reason=%s sub=%s", reason, claims["sub"])
        raise _unauthorized("Invalid or expired token")
    # The role always comes from the database, never only from the token
    return AuthContext(user_id=user["user_id"], username=user["username"], role=user["role"],
                       jti=claims["jti"], expires_at=datetime.fromtimestamp(claims["exp"], tz=timezone.utc),
                       must_change_password=bool(user["must_change_password"]))


@router.get("/me", response_model=MeResponse, responses=UNAUTHORIZED)
def me(current: AuthContext = Depends(get_current_user)) -> MeResponse:
    """The signed-in user, their role and every permission that role holds."""
    return MeResponse(user_id=current.user_id, username=current.username, role=current.role,
                      permissions=permissions_for(current.role), must_change_password=current.must_change_password)


# A revocation is kept a little longer than the token itself would live (no clock leeway is allowed)
REVOCATION_GRACE = timedelta(minutes=5)


def purge_expired_revocations(conn: Connection, now: datetime | None = None) -> int:
    """Forget logged-out tokens that have expired anyway (finding F-08). Returns how many were removed.

    An expired token is refused by its own "exp" claim, so its revocation entry is no
    longer needed. The database refuses to delete the entry of a token that is still
    valid (migration 0011), so this can never bring a logged-out token back to life.
    """
    cutoff = (now or datetime.now(timezone.utc)) - REVOCATION_GRACE
    removed = conn.execute(delete(revoked_tokens).where(revoked_tokens.c.expires_at < cutoff)).rowcount
    conn.commit()
    return removed


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, responses=UNAUTHORIZED)
def logout(current: AuthContext = Depends(get_current_user),
           conn: Connection = Depends(get_connection)) -> None:
    conn.execute(insert(revoked_tokens).values(
        jti=current.jti, user_id=current.user_id, expires_at=current.expires_at))
    conn.commit()
    security_log.info("logout username=%s", current.username)


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT,
             responses={**UNAUTHORIZED, 400: {"description": "Current password is wrong"}, **INVALID,
                        **RATE_LIMITED})
@limiter.limit(login_limit)
def change_password(request: Request, body: PasswordChange,
                    current: AuthContext = Depends(get_current_user),
                    conn: Connection = Depends(get_connection)) -> Response:
    """Change your own password. All your sessions end, including this one: sign in again."""
    stored = conn.execute(select(users.c.password_hash).where(users.c.user_id == current.user_id)).scalar_one()
    if not verify_password(stored, body.current_password):
        security_log.warning("password_change_failed reason=wrong_current_password username=%s", current.username)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password change failed")
    problems = password_problems(body.new_password, current.username)
    if body.new_password == body.current_password:
        problems.append("must be different from the current password")
    if problems:
        raise HTTPException(422, "Password does not meet the policy: " + "; ".join(problems))
    conn.execute(update(users).where(users.c.user_id == current.user_id).values(
        password_hash=hash_password(body.new_password), tokens_valid_after=sessions_cutoff(),
        must_change_password=False, temp_password_expires_at=None))
    conn.commit()
    security_log.info("password_changed username=%s", current.username)
    return Response(status_code=status.HTTP_204_NO_CONTENT)

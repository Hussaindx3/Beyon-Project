"""Rate limiting of login attempts (threat model F-05, SR-03, TC-13).

Account lockout stops guessing against ONE account. Rate limiting per client
address also stops password spraying (one password tried against many
accounts) and stops floods of Argon2id checks, which each use 64 MiB of memory.

The counters live in the API's memory (one API process in this lab). Behind the
Nginx proxy planned for week 5, the client address will come from the proxy and
Nginx will add its own limit as a second layer.
"""
import logging

from fastapi import Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.config import settings

security_log = logging.getLogger("ran_security")

limiter = Limiter(key_func=get_remote_address)


def login_limit() -> str:
    """Read on every request, so the limit can be changed in settings (and in tests)."""
    return settings.login_rate_limit


def forgot_password_limit() -> str:
    """"Forgot your password?" requests per client address (DC-68): a request only tells the Admins, but a flood of
    them would bury the real ones."""
    return settings.forgot_password_rate_limit


async def too_many_requests(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    route = getattr(request.scope.get("route"), "path", "unknown")
    retry_after = exc.limit.limit.get_expiry() if getattr(exc, "limit", None) else 60
    security_log.warning("rate_limited route=%s client=%s", route, get_remote_address(request))
    return JSONResponse(status_code=429, content={"detail": "Too many requests"},
                        headers={"Retry-After": str(retry_after)})

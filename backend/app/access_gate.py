"""Cloudflare Access, checked by the lab itself on the free cloud host (HOSTING_OPTIONS.md, section 4.5, change 3).

In the lab, Cloudflare reaches the laptop only through the tunnel, so every visitor on the tunnel's door has
passed Cloudflare Access. A cloud host is different: its own address (and its edge, with any Host header) can be
reached without going through Cloudflare, which would skip the gate. So there Nginx asks this endpoint about
every request before passing it on (auth_request), and only requests that carry Cloudflare's signed Access token
for one of the lab's own Access applications get through:

    GET /internal/access-check     204: a valid token   401: none, or not valid   404: no team set (the lab)

The token is the "Cf-Access-Jwt-Assertion" header Cloudflare adds after a person (one-time PIN) or a RAN Guard
computer (service token) passed the gate. It is checked as Cloudflare documents: an RS256 signature by one of
the team's published keys (https://<team>.cloudflareaccess.com/cdn-cgi/access/certs, cached), the issuer (the
team), the audience (an Access application of this lab), and its expiry. Anything else is refused, and the
check fails closed: when the keys cannot be fetched, nothing gets through.

Refusals are written to the container log only, not to the audit chain: they come from anyone on the internet,
and writing each to the database would let anybody fill it.
"""
import logging

import jwt
from fastapi import APIRouter, Request, Response, status

from app.config import settings

router = APIRouter(include_in_schema=False)
logger = logging.getLogger("ran_api")

HEADER = "cf-access-jwt-assertion"
MAX_TOKEN = 8192
LEEWAY_SECONDS = 30
_keys: jwt.PyJWKClient | None = None


def configured() -> bool:
    return bool(settings.cf_access_team_domain and settings.cf_access_audiences)


def audiences() -> list[str]:
    return [tag for tag in settings.cf_access_audiences.split(",") if tag]


def issuer() -> str:
    return f"https://{settings.cf_access_team_domain}"


def signing_keys() -> jwt.PyJWKClient:
    """Cloudflare's published keys for the team, fetched once and kept for an hour."""
    global _keys
    if _keys is None:
        _keys = jwt.PyJWKClient(f"{issuer()}/cdn-cgi/access/certs", cache_keys=True, lifespan=3600, timeout=5)
    return _keys


def token_is_valid(token: str) -> tuple[bool, str]:
    """(True, "") for a genuine, current Access token for one of this lab's applications; else (False, why)."""
    if not token or len(token) > MAX_TOKEN:
        return False, "missing"
    try:
        key = signing_keys().get_signing_key_from_jwt(token).key
        jwt.decode(token, key, algorithms=["RS256"], audience=audiences(), issuer=issuer(), leeway=LEEWAY_SECONDS,
                   options={"require": ["exp", "iat", "iss", "aud"]})
    except jwt.PyJWKClientError:
        return False, "keys_unavailable"                     # fail closed
    except jwt.InvalidTokenError as problem:
        return False, type(problem).__name__
    return True, ""


@router.get("/internal/access-check")
def access_check(request: Request) -> Response:
    if not configured():
        return Response(status_code=status.HTTP_404_NOT_FOUND)
    valid, reason = token_is_valid(request.headers.get(HEADER, ""))
    if not valid:
        logger.info("access_token_refused reason=%s", reason)
        return Response(status_code=status.HTTP_401_UNAUTHORIZED)
    return Response(status_code=status.HTTP_204_NO_CONTENT)

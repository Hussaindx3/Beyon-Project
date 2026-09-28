"""Authorisation: the one dependency every protected endpoint uses.

Usage in an endpoint:

    @router.get("/audit/events")
    def list_events(current: AuthContext = Depends(require("audit:read"))): ...

The check runs on the server for every request (deny by default). A missing
permission gives HTTP 403 with a generic message, and the denial is written to
the security log without any request values.
"""
import logging

from fastapi import Depends, HTTPException, Request, status

from app.auth import AuthContext, get_current_user
from app.permissions import PERMISSIONS, is_allowed

security_log = logging.getLogger("ran_security")

NOT_ALLOWED = "Not allowed"


def route_template(request: Request) -> str:
    """The route pattern (for example /admin/users/{user_id}), never raw user text."""
    return getattr(request.scope.get("route"), "path", "unknown")


def require(permission: str):
    """Build a dependency that lets the request through only if the user's role holds `permission`."""
    if permission not in PERMISSIONS:
        raise ValueError(f"Unknown permission '{permission}'")   # a typo must fail at start-up, not allow access

    def check(request: Request, current: AuthContext = Depends(get_current_user)) -> AuthContext:
        if not is_allowed(current.role, permission):
            security_log.warning("access_denied username=%s role=%s permission=%s route=%s",
                                 current.username, current.role, permission, route_template(request))
            raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_ALLOWED)
        return current

    check.permission = permission   # lets the tests find which permission protects each route
    return check

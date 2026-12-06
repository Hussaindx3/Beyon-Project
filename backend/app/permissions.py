"""Role-based access control (RBAC) matrix: who may do what.

This file is the single source of truth. The table in docs/design_spec.md
(section 4.1) must match it, and a test checks that they agree.

Rules:
* deny by default: a role may do something only if it is listed here;
* an unknown permission name is refused and is a programming error;
* extra rules that depend on the record (for example "never approve your own
  correction") are checked in the endpoint itself, on top of this table.
"""
from app.schema import ROLES

ADMIN, ENGINEER, ANALYST, AUDITOR, INTERN = ROLES
EVERYONE = frozenset(ROLES)

PERMISSIONS: dict[str, frozenset] = {
    # RAN data
    "sites:read":            EVERYONE,                    # sensitive fields masked unless sites:read_sensitive
    "sites:read_sensitive":  frozenset({ENGINEER}),
    "datasets:upload":       frozenset({ENGINEER, ANALYST}),
    # Data quality
    "validation:run":        frozenset({ENGINEER, ANALYST}),
    "validation:read":       frozenset({ENGINEER, ANALYST, AUDITOR}),
    "corrections:propose":   frozenset({ENGINEER, ANALYST}),
    "corrections:read":      frozenset({ENGINEER, ANALYST, AUDITOR}),  # Analyst: own requests only
    "corrections:approve":   frozenset({ENGINEER}),                    # never own request (SoD-1)
    "core:publish":          frozenset({ENGINEER}),                    # move reviewed data into core
    # Sheets of new sites (DC-61): an engineer, or the manager (Admin) when no engineer can, decides another
    # person's sheet; never one's own, and the Admin never one from an account made in the last 7 days
    "site_sheets:read":      frozenset({ADMIN, ENGINEER, ANALYST, AUDITOR}),
    "site_sheets:decide":    frozenset({ADMIN, ENGINEER}),
    # Integrity, audit and security monitoring
    "integrity:verify":      frozenset({ADMIN, AUDITOR}),
    "integrity:read_alerts": frozenset({ADMIN, AUDITOR}),
    "audit:read":            frozenset({ADMIN, AUDITOR}),
    "audit:verify_chain":    frozenset({ADMIN, AUDITOR}),
    "security_events:read":  frozenset({ADMIN, AUDITOR}),                # also behaviour findings and user risk
    "security_findings:triage": frozenset({AUDITOR}),                    # independent review; never own findings
    # Anomaly detection and risk
    "anomalies:run":         frozenset({ENGINEER, ANALYST}),
    "anomalies:read":        frozenset({ENGINEER, ANALYST, AUDITOR}),
    "risk:read":             frozenset({ENGINEER, ANALYST, AUDITOR}),
    # Exports (always masked; the read permission of the data is needed as well)
    "data:export":           frozenset({ENGINEER, ANALYST, AUDITOR}),
    # Checking any file before opening it (RAN Guard's checks on the server; nothing is stored)
    "files:scan":            EVERYONE,
    # Dashboards
    "dashboard:quality":     EVERYONE,
    "dashboard:security":    frozenset({ADMIN, AUDITOR}),
    # Account administration
    "users:manage":          frozenset({ADMIN}),
    "users:change_role":     frozenset({ADMIN}),                       # never own account (SoD-4)
    # Deleting an account (DC-63): an Admin asks (never for their own), two RAN Engineers approve (never the Admin
    # who asked, never the account itself, and never from an account made in the last 7 days)
    "users:delete":          frozenset({ADMIN}),
    "account_deletions:read":    frozenset({ADMIN, ENGINEER, AUDITOR}),     # Engineer: those waiting for them
    "account_deletions:approve": frozenset({ENGINEER}),
}

# Routes anyone may call without signing in. Every other route must require a
# signed-in user, and (except the user's own session routes) a permission.
# "/guard/reports" needs no signed-in user: RAN Guard computers send a device token instead, which
# app/guard_reports.py checks (a token for its own audience that only allows reports).
# "/auth/forgot-password" needs none either: a person who forgot their password cannot sign in. It only tells the
# Admins, with the same answer for every name and a limit per address (app/password_resets.py, DC-68).
PUBLIC_ROUTES = frozenset({"/health", "/health/db", "/auth/login", "/auth/forgot-password", "/guard/reports"})
SESSION_ROUTES = frozenset({"/auth/me", "/auth/logout", "/auth/change-password"})


def is_allowed(role: str, permission: str) -> bool:
    """True only if the permission exists and the role is listed for it."""
    return role in PERMISSIONS.get(permission, frozenset())


def permissions_for(role: str) -> list:
    """Every permission a role holds, sorted (shown by /auth/me)."""
    return sorted(name for name, roles in PERMISSIONS.items() if role in roles)

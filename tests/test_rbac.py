"""Role-based access control tests (SR-04, SR-05, TC-04, TC-15, EM-07).

1. The RBAC table in docs/design_spec.md and app/permissions.py must agree.
2. Every route must be public, a session route, or protected by exactly one permission.
3. Every role calls every protected route: denied exactly when the matrix says so.
4. Account administration works and respects separation of duties (SoD-4).
"""
import re
from pathlib import Path

import pytest
from fastapi.routing import APIRoute

from app.auth import get_current_user
from app.authz import require
from app.main import app
from app.permissions import (PERMISSIONS, PUBLIC_ROUTES, SESSION_ROUTES, is_allowed,
                             permissions_for)
from app.schema import ROLES
from app.users import create_user
from tests.test_auth import PASSWORD, bearer, client, db, login  # noqa: F401  (shared fixtures)

ROOT = Path(__file__).resolve().parent.parent
ROLE_USERS = {"Admin": "admin1", "RAN Engineer": "eng1", "Data Analyst": "analyst1",
              "Auditor": "auditor1", "Intern": "intern1"}


@pytest.fixture
def people(db):
    """One account per role (eng1 already exists in the shared fixture)."""
    with db.connect() as conn:
        for role, username in ROLE_USERS.items():
            if username != "eng1":
                create_user(conn, username, role, PASSWORD)
    return ROLE_USERS


def token_for(client, username: str) -> str:
    response = login(client, username=username)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def ids(client, username: str) -> int:
    return client.get("/auth/me", headers=bearer(token_for(client, username))).json()["user_id"]


# --------------------------------------------------------------------------- the matrix itself

def matrix_from_design_document() -> dict:
    text = (ROOT / "docs" / "design_spec.md").read_text(encoding="utf-8")
    section = text.split("### 4.1", 1)[1].split("### 4.2", 1)[0]
    matrix = {}
    for line in section.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        permission = re.search(r"`([^`]+)`", cells[0]).group(1)
        matrix[permission] = {role for role, cell in zip(ROLES, cells[1:6]) if cell != "❌"}
    return matrix


def test_code_matrix_matches_design_document():
    documented = matrix_from_design_document()
    assert documented == {name: set(roles) for name, roles in PERMISSIONS.items()}


def test_unknown_permission_is_denied_and_rejected_at_start_up():
    assert not is_allowed("Admin", "sites:delete")
    with pytest.raises(ValueError, match="Unknown permission"):
        require("sites:delete")


# --------------------------------------------------------------------------- every route is covered

def _calls(dependant):
    for dependency in dependant.dependencies:
        yield dependency.call
        yield from _calls(dependency)


def route_permissions(route: APIRoute) -> list:
    return [call.permission for call in _calls(route.dependant) if hasattr(call, "permission")]


def _api_routes(routes):
    """All endpoint routes, including those inside included routers."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router"):          # FastAPI wraps included routers
            yield from _api_routes(route.original_router.routes)


API_ROUTES = list(_api_routes(app.routes))
PROTECTED = [(route, route_permissions(route)[0]) for route in API_ROUTES if route_permissions(route)]


def test_every_route_is_public_session_or_protected():
    assert PROTECTED, "no protected routes were found: the route walk is broken"
    paths = {route.path for route in API_ROUTES}
    assert PUBLIC_ROUTES <= paths and SESSION_ROUTES <= paths, "stale route lists in app/permissions.py"
    for route in API_ROUTES:
        found = route_permissions(route)
        if route.path in PUBLIC_ROUTES:
            assert not found, f"{route.path} is public but declares a permission"
        elif route.path in SESSION_ROUTES:
            assert get_current_user in set(_calls(route.dependant)), f"{route.path} must require sign-in"
        else:
            assert len(found) == 1, f"{sorted(route.methods)} {route.path} has no permission check"


@pytest.mark.parametrize("role", ROLES)
def test_every_role_against_every_protected_route(client, people, role):
    token = token_for(client, people[role])
    wrong = []
    for route, permission in PROTECTED:
        path = re.sub(r"\{[^}]+\}", "999999", route.path)       # an ID that does not exist
        method = sorted(route.methods)[0]
        response = client.request(method, path, json={}, headers=bearer(token))
        expected_denied = not is_allowed(role, permission)
        if (response.status_code == 403) != expected_denied:
            wrong.append(f"{method} {route.path}: got {response.status_code}")
        if expected_denied:
            assert response.json() == {"detail": "Not allowed"}
    assert not wrong, f"{role}: " + "; ".join(wrong)


def test_denial_is_logged_without_request_values(client, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    token = token_for(client, "intern1")
    assert client.get("/admin/users", headers=bearer(token)).status_code == 403
    assert any("access_denied username=intern1 role=Intern permission=users:manage route=/admin/users"
               in record.getMessage() for record in caplog.records)


def test_me_lists_the_permissions_of_the_role(client, people):
    me = client.get("/auth/me", headers=bearer(token_for(client, "intern1"))).json()
    assert me["permissions"] == ["dashboard:quality", "files:scan", "sites:read"]
    assert len(permissions_for("Admin")) == 15                     # with deleting accounts (DC-63)


# --------------------------------------------------------------------------- account administration

NEW_USER = {"username": "newuser", "role": "Intern", "password": "a-long-enough-new-password"}


def test_admin_creates_a_user_who_can_sign_in(client, people):
    admin = bearer(token_for(client, "admin1"))
    response = client.post("/admin/users", json=NEW_USER, headers=admin)
    assert response.status_code == 201
    created = response.json()
    assert created["role"] == "Intern" and created["must_change_password"] is True
    assert NEW_USER["password"] not in response.text and "hash" not in response.text and "$argon2" not in response.text
    signed_in = login(client, username="newuser", password=NEW_USER["password"])
    assert signed_in.status_code == 200 and signed_in.json()["password_change_required"] is True


def test_duplicate_username_is_rejected(client, people):
    admin = bearer(token_for(client, "admin1"))
    assert client.post("/admin/users", json={**NEW_USER, "username": "eng1"}, headers=admin).status_code == 409


def test_weak_password_is_rejected_without_echoing_it(client, people):
    admin = bearer(token_for(client, "admin1"))
    response = client.post("/admin/users", json={**NEW_USER, "password": "Short-Pass1"}, headers=admin)
    assert response.status_code == 422
    assert "at least 15" in response.text and "Short-Pass1" not in response.text


@pytest.mark.parametrize("change", [{"is_active": False}, {"role": "Superuser"}])
def test_unknown_fields_and_roles_are_rejected(client, people, change):
    """Mass assignment (extra fields) and invented roles are refused."""
    admin = bearer(token_for(client, "admin1"))
    assert client.post("/admin/users", json={**NEW_USER, **change}, headers=admin).status_code == 422


def test_disabled_user_loses_access_immediately(client, people):
    admin = bearer(token_for(client, "admin1"))
    analyst_token = token_for(client, "analyst1")
    analyst_id = ids(client, "analyst1")
    assert client.post(f"/admin/users/{analyst_id}/disable", headers=admin).json()["is_active"] is False
    assert client.get("/auth/me", headers=bearer(analyst_token)).status_code == 401
    assert login(client, username="analyst1").status_code == 401
    client.post(f"/admin/users/{analyst_id}/enable", headers=admin)
    assert login(client, username="analyst1").status_code == 200


def test_admin_unlocks_a_locked_account(client, people):
    analyst_id = ids(client, "analyst1")
    for _ in range(5):
        login(client, username="analyst1", password="wrong-password-attempt")
    assert login(client, username="analyst1").status_code == 401          # locked
    admin = bearer(token_for(client, "admin1"))
    assert client.post(f"/admin/users/{analyst_id}/unlock", headers=admin).json()["locked"] is False
    assert login(client, username="analyst1").status_code == 200


def test_role_change_applies_at_once_and_is_logged(client, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    engineer_token = token_for(client, "eng1")
    engineer_id = ids(client, "eng1")
    admin = bearer(token_for(client, "admin1"))
    response = client.patch(f"/admin/users/{engineer_id}/role", json={"role": "Data Analyst"}, headers=admin)
    assert response.json()["role"] == "Data Analyst"
    # the same, still-valid token now carries the new, lower role
    assert client.get("/auth/me", headers=bearer(engineer_token)).json()["role"] == "Data Analyst"
    assert any("admin_action action=change_role actor=admin1 target=eng1 old_role=RAN_Engineer "
               "new_role=Data_Analyst" in record.getMessage() for record in caplog.records)


def test_admin_cannot_change_own_role_or_disable_self(client, people, caplog):
    caplog.set_level("INFO", logger="ran_security")
    admin = bearer(token_for(client, "admin1"))
    admin_id = ids(client, "admin1")
    assert client.patch(f"/admin/users/{admin_id}/role", json={"role": "Auditor"}, headers=admin).status_code == 403
    assert client.post(f"/admin/users/{admin_id}/disable", headers=admin).status_code == 403
    assert sum("sod_violation rule=SoD-4" in record.getMessage() for record in caplog.records) == 2


def test_user_list_never_contains_password_hashes(client, people):
    response = client.get("/admin/users", headers=bearer(token_for(client, "admin1")))
    assert response.status_code == 200 and len(response.json()) == 5
    assert "argon2" not in response.text and "password_hash" not in response.text
    assert set(response.json()[0]) == {"user_id", "username", "role", "is_active", "locked", "must_change_password",
                                         "deleted", "deletion_waiting"}


def test_unknown_user_gives_404(client, people):
    admin = bearer(token_for(client, "admin1"))
    assert client.post("/admin/users/999999/unlock", headers=admin).status_code == 404

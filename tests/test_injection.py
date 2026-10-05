"""Injection testing of every read endpoint (TC-12; SR-10, SR-11; threat model T-12).

Every query and path parameter of every GET endpoint gets each payload below, sent by a role that
may call the endpoint, on a lab with real (synthetic) data in it. Nothing may crash (5xx), echo the
payload back, return a record or a match it should not, or change the database: values are bound
parameters (SQLAlchemy) and are checked against types, patterns and fixed lists first.
"""
from urllib.parse import quote

import pytest
from sqlalchemy import func, select

from app.permissions import is_allowed
from app.schema import audit_event, sites, users
from tests.test_anomalies import next_month, upload  # noqa: F401  (shared fixtures)
from tests.test_auth import bearer, client, db  # noqa: F401
from tests.test_corrections import dataset, lab, propose  # noqa: F401
from tests.test_rbac import API_ROUTES, ROLE_USERS, people, route_permissions, token_for  # noqa: F401

PAYLOADS = [
    "' OR '1'='1", "1 OR 1=1", "'; DROP TABLE app.users; --", "1' UNION SELECT username, password_hash FROM app.users --",
    "' AND pg_sleep(3) --", '" OR ""="', "%' OR '%'='", "’ OR 1=1 --", "admin'--",
    "<script>alert(1)</script>", "../../../../etc/passwd", "{{7*7}}${7*7}", "x\r\nX-Injected: 1",
    "\x00", "-1", "1e309", "9" * 40, "A" * 5000,
]
GET_ROUTES = [r for r in API_ROUTES if "GET" in r.methods and route_permissions(r)]


def caller(route) -> str:
    permission = route_permissions(route)[0]
    return next(user for role, user in ROLE_USERS.items() if is_allowed(role, permission))


def counts(db) -> dict:
    with db.connect() as conn:
        return {name: conn.execute(select(func.count()).select_from(table)).scalar_one()
                for name, table in (("users", users), ("sites", sites))}


@pytest.fixture
def filled(client, lab, next_month, people):
    """A lab with a published batch, next month's upload and one anomaly run."""
    analyst = lab["tokens"]["analyst1"]
    anomaly_run = client.post("/anomalies/runs", json={"batch_id": next_month["batch_id"]}, headers=analyst).json()
    site_id = client.get("/sites?limit=1", headers=lab["tokens"]["eng1"]).json()["items"][0]["site_id"]
    ids = {"batch_id": lab["batch_id"], "request_id": 1, "publication_id": 1, "site_id": site_id,
           "run_id": lab["run"]["run_id"], "check_id": 1}
    return {"ids": ids, "anomaly_run": anomaly_run["run_id"]}


def valid(route, name, filled):
    if name == "run_id" and route.path.startswith(("/anomalies", "/risk", "/exports/anomalies")):
        return filled["anomaly_run"]
    return filled["ids"].get(name)


def test_payloads_in_every_parameter_are_only_data(client, db, filled):
    before = counts(db)
    tokens = {user: bearer(token_for(client, user)) for user in set(ROLE_USERS.values())}
    problems, requests = [], 0
    for route in GET_ROUTES:
        headers = tokens[caller(route)]
        path_params = {p.alias: valid(route, p.alias, filled) for p in route.dependant.path_params}
        required = {p.alias: valid(route, p.alias, filled) for p in route.dependant.query_params
                    if p.field_info.is_required()}
        targets = [("path", p.alias) for p in route.dependant.path_params] + \
                  [("query", p.alias) for p in route.dependant.query_params]
        for kind, name in targets:
            for payload in PAYLOADS:
                path = route.path
                values = {**path_params, **({name: payload} if kind == "path" else {})}
                for key, value in values.items():
                    path = path.replace("{" + key + "}", quote(str(value), safe=""))
                params = {**required, **({name: payload} if kind == "query" else {})}
                response = client.get(path, params=params, headers=headers)
                requests += 1
                where = f"GET {route.path} {kind} {name}={payload[:30]!r}"
                if response.status_code >= 500:
                    problems.append(f"{where}: {response.status_code}")
                    continue
                if len(payload) >= 4 and payload in response.text:
                    problems.append(f"{where}: payload echoed back")
                if response.status_code == 200:
                    data = response.json() if response.headers["content-type"].startswith("application/json") else None
                    if isinstance(data, dict) and "total" in data and data["total"] != 0:
                        problems.append(f"{where}: matched {data['total']} records")
                    elif isinstance(data, list) and data:
                        problems.append(f"{where}: returned {len(data)} records")
                    elif data is None or ("total" not in data and not isinstance(data, list)):
                        problems.append(f"{where}: returned a record or a file")
    assert requests > 1200 and not problems, "\n".join(problems[:40])            # 70 parameters x 18 payloads
    assert counts(db) == before                                                   # nothing dropped or added

    verified = client.post("/audit/verify-chain", headers=tokens["auditor1"]).json()
    assert verified["valid"] is True                                              # the evidence is intact


def test_sign_in_with_injection_payloads_never_succeeds(client, people):
    for payload in PAYLOADS:
        response = client.post("/auth/login", json={"username": payload, "password": payload})
        assert response.status_code in (401, 422) and payload not in response.text


def test_payloads_in_stored_text_stay_text(client, db, lab):
    """Free text (a correction's source and reason) is stored and shown back exactly, never run."""
    before = counts(db)
    reason = "'; DROP TABLE app.users; -- <script>alert(1)</script>"
    created = propose(client, lab, "eng1", table="sites", action="exclude", record_id="BH-CAP-0001",
                      source_reference="=HYPERLINK(\"http://evil.example\") {{7*7}}", justification=reason)
    assert created.status_code == 201, created.text
    shown = client.get(f"/corrections/{created.json()['request_id']}", headers=lab["tokens"]["eng1"]).json()
    assert shown["justification"] == reason and shown["source_reference"].startswith("=HYPERLINK")
    assert counts(db) == before
    with db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(audit_event)).scalar_one() > 0

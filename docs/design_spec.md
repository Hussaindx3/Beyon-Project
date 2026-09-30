# D3 – System Design Specification

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Hussein Abdullah (202204456) |
| **Version** | 0.7 draft, 30 September 2026 (temporary passwords must be changed at first sign-in, F-09) |
| **Review** | Milestone M2, 7 October 2026 (mentor and academic supervisor) |
| **Related** | D2 threat model (`docs/threat_model.md`), data dictionary (`docs/data_dictionary.md`) |

This document fixes the design decisions that the remaining build weeks depend on: the database layout and roles, the API contract, **who may do what** (the RBAC matrix), and how every security requirement will be tested. Items marked *(to confirm)* need the mentor's input.

---

## 1. Design changes since the proposal

| # | Change | Reason |
|---|---|---|
| DC-1 | Records are never edited directly. `PATCH /sites/{id}` is replaced by the correction workflow (`POST /corrections` → approve by a second engineer). | A direct edit endpoint would bypass the four-eyes rule (SR-05). Every substantive change now has a proposer, an approver, a source and a justification. |
| DC-2 | A one-off `migrate` service holds the database administrator password; the API never does. | Threat-model finding F-01 (fixed 28 Sep). |
| DC-3 | Data Analysts see only the correction requests they created; engineers and auditors see all. | Proposed values can contain precise coordinates that Analysts are not entitled to see (object-level authorisation, API1:2023). |
| DC-4 | New admin endpoints to unlock and disable accounts. | Threat-model finding F-07 (lockout can be abused), and immediate removal of access for leavers. |
| DC-5 | Two test cases added: TC-16 (invalid input is not echoed) and TC-17 (the API cannot use administrator credentials). | Regression tests for F-02 and F-01. |
| DC-6 | Refresh tokens are not implemented; users sign in again after 15 minutes. | Keeps the token design simple and short-lived for the prototype; can be added later without changing the API. |
| DC-7 | Passwords set by an admin (new account or reset) or generated on the command line are **temporary**: until the user replaces them, every endpoint except `/auth/me`, `/auth/logout` and `/auth/change-password` answers 403 "Password change required", and after 24 hours (`TEMP_PASSWORD_HOURS`) they no longer sign in. `POST /auth/login` returns `password_change_required`; test case TC-18 added. | Threat-model finding F-09 (found in manual testing, 29 Sep): an admin who knows a user's password could act under that user's name, for example approve a correction as an engineer, which would defeat the four-eyes rule. |

---

## 2. Database design

### 2.1 Schemas

| Schema | Purpose | Status |
|---|---|---|
| `staging` | Raw uploads exactly as received, all text; insert-only | Built |
| `core` | Validated RAN data with types, keys, foreign keys and CHECK constraints | Built |
| `app` | Users, revoked tokens, validation issues, correction requests | Users and tokens built; rest W3–4 |
| `audit` | Audit events, security events, integrity records; append-only | W5 |

### 2.2 Tables

**Built** (see `app/schema.py` and `docs/data_dictionary.md` for every column):
`staging.load_batch`, six `staging.*` tables, `core.controllers`, `core.sites`, `core.sectors`, `core.cells`, `core.equipment`, `core.transmission`, `app.users`, `app.revoked_tokens`.

**Planned:**

| Table | Key columns | Week |
|---|---|---|
| `app.validation_issue` | issue_id, run_id, rule_id, entity, record_id, field, severity, status, detected_at, resolution_note | W3 |
| `app.validation_run` | run_id, batch_id, started_by, started_at, rules_version, issue_count | W3 |
| `app.correction_request` | request_id, entity, record_id, field, old_value, proposed_value, source_reference, justification, proposed_by, proposed_at, decided_by, decided_at, status (pending / approved / rejected / applied) | W4 |
| `audit.integrity_record` | entity, record_id, algorithm, key_id, digest, sealed_at, last_verified_at, verification_status | W5 |
| `audit.audit_event` | event_id, actor, role, action, target, field, old_value (masked), new_value (masked), result, source, server_ts_utc, prev_hash, event_hash | W5 |
| `audit.security_event` | event_id, type, username, source, severity, details, server_ts_utc, risk_score, status | W5 |
| `audit.chain_anchor` | anchor_id, last_event_id, last_hash, event_count, anchored_at (copy written to a separate volume) | W5 |

### 2.3 Database roles

| Role | Privileges | Used by | Status |
|---|---|---|---|
| `ran_admin` | Superuser; creates schemas, tables and roles | `db` and `migrate` services only | Built |
| `ran_app` | `staging`: SELECT, INSERT · `core`: SELECT, INSERT, UPDATE · `app`: SELECT, INSERT, UPDATE (no DELETE, no DDL) · `audit`: SELECT, INSERT only · 30 s statement timeout | API | Built (audit grants W5) |
| `ran_audit_ro` | SELECT on `audit` only | Chain verification job | W5 |

A trigger on every `audit` table rejects UPDATE and DELETE even for a role that was wrongly granted them (defence in depth, SR-07, TC-09).

---

## 3. Roles

| Role | Who (in a real deployment) | Purpose in the system |
|---|---|---|
| **Admin** | IT / system administrator | Manages accounts and roles. Does **not** work with RAN data or audit evidence. |
| **RAN Engineer** | Radio back-office engineer | Owns data correctness: uploads, validates, proposes and approves corrections, sees precise values. |
| **Data Analyst** | Reporting / planning analyst | Uploads and analyses data, proposes corrections, sees masked sensitive fields. |
| **Auditor** | Internal audit / security team | Independent, read-only oversight: audit trail, integrity, security events. |
| **Intern** | Trainee | Read-only view of masked data and the quality dashboard. |

Each user has exactly one role. The role is read from the database on every request, so a change takes effect immediately (never trusted from the token).

---

## 4. RBAC matrix

✅ allowed · 🔒 allowed with masked sensitive fields · ❌ denied (HTTP 403) · **Own** = only records the user created.

### 4.1 Permissions by role

| Permission | Admin | RAN Engineer | Data Analyst | Auditor | Intern |
|---|:-:|:-:|:-:|:-:|:-:|
| `sites:read` — list and view RAN records | 🔒 | ✅ | 🔒 | 🔒 | 🔒 |
| `sites:read_sensitive` — precise coordinates, full serial numbers | ❌ | ✅ | ❌ | ❌ | ❌ |
| `datasets:upload` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `validation:run` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `validation:read` — issues and runs | ❌ | ✅ | ✅ | ✅ | ❌ |
| `corrections:propose` | ❌ | ✅ | ✅ ¹ | ❌ | ❌ |
| `corrections:read` | ❌ | ✅ | Own | ✅ | ❌ |
| `corrections:approve` / `reject` | ❌ | ✅ ² | ❌ | ❌ | ❌ |
| `integrity:verify` — run a verification sweep | ✅ | ❌ | ❌ | ✅ | ❌ |
| `integrity:read_alerts` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `audit:read` — audit events | ✅ | ❌ | ❌ | ✅ | ❌ |
| `audit:verify_chain` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `security_events:read` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `anomalies:run` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `anomalies:read` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `risk:read` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `dashboard:quality` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `dashboard:security` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `users:manage` — create, disable, unlock | ✅ | ❌ | ❌ | ❌ | ❌ |
| `users:change_role` | ✅ ³ | ❌ | ❌ | ❌ | ❌ |

¹ Analysts cannot propose values for sensitive fields (coordinates, serial numbers), because they cannot see them.
² Never for a request the engineer proposed (four-eyes rule).
³ Never for the admin's own account; every role change is a high-risk audit event.

**Count:** 20 permissions. Admin 10, RAN Engineer 12, Data Analyst 10, Auditor 12, Intern 2. Nothing is allowed unless it appears in this table (deny by default).

### 4.2 Separation-of-duties rules

| ID | Rule | Enforced by |
|---|---|---|
| SoD-1 | The proposer of a correction cannot approve or reject it. | API check on `proposed_by` ≠ current user, **and** database constraint `ck_correction_four_eyes` (built) |
| SoD-2 | The Admin cannot change RAN data, corrections or validation results. | No data permissions in the matrix |
| SoD-3 | Nobody can change or delete audit or security evidence, through the API or directly with `ran_app`. | No endpoint exists; `ran_app` has INSERT and SELECT only; UPDATE/DELETE trigger |
| SoD-4 | The Admin cannot change their own role or disable their own account. | API check; attempt logged as high-risk |
| SoD-5 | The Auditor is read-only everywhere (verification runs only read and report). | Matrix; verification writes only alerts |

### 4.3 Field-level visibility (property-level authorisation, API3:2023)

| Field | RAN Engineer | Admin, Data Analyst, Auditor | Intern |
|---|---|---|---|
| `latitude`, `longitude` | Precise (6 decimals) | Generalised to 2 decimals (about 1 km) | Generalised to 2 decimals |
| `equipment.serial_number` | Full | Last 4 characters (`****1234`) | Hidden |
| Correction `old_value` / `proposed_value` on a sensitive field | Full | Masked as above | Not visible |
| All other fields | Full | Full | Full |

Masking happens on the server before the response is built; the dashboard never receives the precise value.

### 4.4 Denials

- **Missing permission:** HTTP **403** `{"detail": "Not allowed"}`, and an `access_denied` security event with user, role, permission and route (no request values).
- **Record the user may not see** (for example another Analyst's correction): HTTP **404**, the same answer as for a record that does not exist, so IDs cannot be probed (BOLA, API1:2023).
- **No or bad token:** HTTP **401** (already built).

### 4.5 How it is enforced in code (built 28 Sep)

1. The matrix lives in one file (`app/permissions.py`) as data. A test reads the table in section 4.1 of this document and fails if it differs from the code.
2. Every endpoint declares its permission through one dependency: `Depends(require("corrections:approve"))`.
3. An automated test walks **every route** of the application and fails if a route has no permission and is not on a short public list (`/health`, `/health/db`, `/auth/login`). A forgotten check therefore breaks the build.
4. A second test calls every protected endpoint as every role and compares the status code with this matrix (5 roles × all endpoints, EM-07). New endpoints are included automatically.
5. The first Admin account is created from the command line (`python -m app.users create --role Admin`); after that, accounts are managed through the admin endpoints.

---

## 5. API contract

The full machine-readable contract is generated by FastAPI at `/openapi.json` (development only). Planned endpoints are listed so that the RBAC matrix can be tested against them.

| Group | Method and path | Permission | Status |
|---|---|---|---|
| Health | `GET /health`, `GET /health/db` | Public | Built |
| Auth | `POST /auth/login` (rate-limited: 10 per minute per client, then 429; answer says `password_change_required` for a temporary password) | Public | Built |
| Auth | `GET /auth/me` (returns the user's role, permissions and `must_change_password`), `POST /auth/logout`, `POST /auth/change-password` (ends every session; clears a temporary password) | Any signed-in user, including one on a temporary password | Built |
| Sites | `GET /sites`, `GET /sites/{site_id}` | `sites:read` (+ `sites:read_sensitive` for precise values) | W4 |
| Datasets | `POST /datasets/upload` (six CSV files, 100 MB in total, all-or-nothing) | `datasets:upload` | Built |
| Datasets | `GET /datasets`, `GET /datasets/{batch_id}` | `validation:read` | Built |
| Validation | `POST /validation/runs` | `validation:run` | Built |
| Validation | `GET /validation/runs`, `GET /validation/runs/{id}`, `GET /validation/issues` (filters: rule, severity, table; 100 per page) | `validation:read` | Built |
| Corrections | `POST /corrections` (actions: update, exclude, rename; source and justification required) | `corrections:propose` (sensitive fields: Engineer only) | Built |
| Corrections | `GET /corrections`, `GET /corrections/{id}` | `corrections:read` (Analyst: own only; others get 404) | Built |
| Corrections | `POST /corrections/{id}/approve`, `POST /corrections/{id}/reject` (note required) | `corrections:approve` (never own) | Built |
| Integrity | `POST /integrity/verify` | `integrity:verify` | W5 |
| Integrity | `GET /integrity/alerts` | `integrity:read_alerts` | W5 |
| Audit | `GET /audit/events` | `audit:read` | W5 |
| Audit | `GET /audit/verify-chain` | `audit:verify_chain` | W5 |
| Security | `GET /security/events` | `security_events:read` | W5 |
| Anomalies | `POST /anomalies/run` | `anomalies:run` | W6 |
| Anomalies | `GET /anomalies`, `GET /risk/scores` | `anomalies:read`, `risk:read` | W6 |
| Dashboard | `GET /dashboard/quality` | `dashboard:quality` | W6 |
| Dashboard | `GET /dashboard/security` | `dashboard:security` | W6 |
| Admin | `GET /admin/users`, `POST /admin/users`, `POST /admin/users/{id}/disable`, `/enable`, `/unlock`, `/reset-password` (random temporary password shown once with its expiry; ends the user's sessions). Passwords set here are temporary (DC-7) | `users:manage` (never on own account for disable and reset) | Built |
| Admin | `PATCH /admin/users/{id}/role` | `users:change_role` (not own) | Built |

**Common rules for every endpoint:** every possible error answer (401, 403, 404, 409, 422, 429) is documented in `/docs`; JSON only; request bodies validated by Pydantic schemas (types, lengths, patterns, allowed values); unknown fields rejected; invalid input answered with `{"detail": "Invalid request", "fields": [...]}` and never echoed; list endpoints paginated (maximum 100 items per page); errors never include stack traces; all timestamps UTC (ISO 8601).

---

## 5a. Validation rule engine (built 29 Sep)

| Part | Where | Notes |
|---|---|---|
| Rule catalogue | `quality/rule_catalogue.yaml` | VR-01 to VR-10 with severity, ISO/IEC 25012 dimension, settings and a suggested action; version 1.0 |
| Engine | `quality/engine.py` | 10 built-in checks; works on CSV files and database rows alike; refuses an invalid catalogue |
| Evaluation | `quality/evaluate.py` | Recall and precision per rule against the generator's answer key (EM-03) |
| Command | `python -m quality.validate --data data` | Writes `validation_report.md` and `.json` |

First result (seed 42, 1,000 sites): **361 of 361** injected errors found, **0** false alarms, 381 issues in total (the 331 baseline issues plus 50 incomplete records). Validating 10,000 sites (166,213 records) takes under one second (NFR-01 target: 2 minutes). Upload through the API and storage of runs and issues in the database were added the same day: a run of the 16,500-row dataset through the API gives the same 381 issues.

## 6. Test plan

### 6.1 Test levels

| Level | What | Tool | Where |
|---|---|---|---|
| Unit | Validation rules, password policy, token handling, canonical serialisation, HMAC, chain hashing, risk formula | pytest | `tests/` |
| Integration | Upload → validate → correct → seal → audit, end to end | pytest + HTTPX, PostgreSQL | `tests/`, Docker lab |
| Access control | Every role × every endpoint, own and foreign records | pytest (generated from the matrix) | `tests/test_rbac.py` (W4) |
| Database privileges | What `ran_app` can and cannot do | `python -m app.db_checks` | Docker lab |
| Security abuse cases | TC-01 to TC-18 below | pytest, SQL scripts | `tests/`, Docker lab |
| Static and dependency scans | Code patterns, known vulnerable packages, secrets in Git | Bandit, pip-audit, gitleaks | W7 |
| Dynamic scan | Baseline and active scan of the local API only | OWASP ZAP | W7 |
| Anomaly evaluation | Precision, recall, F1 on labelled data | scikit-learn metrics | W6 |
| Performance | p95 latency, validation of 10,000 records | pytest-benchmark | W7 |
| User acceptance | Usefulness and clarity of findings for RAN engineers | Feedback form | W8 |

### 6.2 Security test cases

| ID | Test | Expected | Status (30 Sep) |
|---|---|---|---|
| TC-01 | Five failed logins for one account | Account locked; event logged | ✅ `test_account_locks_after_five_failed_attempts` (security event table W5) |
| TC-02 | Missing or expired token | 401, no data | ✅ `test_request_without_token_is_rejected`, `test_expired_token_is_rejected` |
| TC-03 | Token with edited role claim, `alg: none`, or another key | 401; event logged | ✅ 3 tests |
| TC-04 | Data Analyst approves a correction or calls an admin endpoint | 403; denial logged | ✅ `test_every_role_against_every_protected_route` (all endpoints, all roles) |
| TC-05 | Analyst opens another user's correction by ID (BOLA) | 404; no data | ✅ `test_analyst_sees_only_own_requests` |
| TC-06 | Intern requests a data-management endpoint or sensitive fields | 403, or fields masked | W4–5 |
| TC-07 | Record changed directly in the database | Mismatch detected; integrity alert | W5 |
| TC-08 | Audit event altered or deleted with elevated rights | Chain verification reports the exact break; anchor mismatch | W5 |
| TC-09 | `ran_app` tries UPDATE or DELETE on an audit table | Permission denied | W5 (same check already passes for `staging`) |
| TC-10 | Oversized, wrong-type or malformed upload | Rejected with a generic error | ✅ loader (5 tests) and upload endpoint (9 tests incl. 413 before reading the body) |
| TC-11 | Formula payload in an uploaded cell, later exported | Neutralised in export | 🟡 stored as text ✅; export W6 |
| TC-12 | SQL-injection payloads in search and filter parameters | Treated as data; no leakage | 🟡 filters validated, injection string refused (`test_issue_filters_are_validated`); ZAP W7 |
| TC-13 | Burst of login requests above the limit | 429; event logged | ✅ `test_login_is_rate_limited_per_client`, `test_spraying_many_usernames_is_also_limited` |
| TC-14 | Data Analyst retrieves a site | Coordinates and serials masked | 🟡 masked in corrections and reports ✅ (`test_sensitive_fields_are_engineer_only_and_masked`); sites endpoint W4–5 |
| TC-15 | Admin changes a role, then tries to delete the log entry | Change logged as high-risk; deletion impossible | 🟡 role change logged, own role blocked ✅; log deletion W5 |
| **TC-16** | Invalid input submitted | 422 with field names only; no values or rules echoed | ✅ `test_invalid_input_is_not_echoed_back` |
| **TC-17** | API tries to use administrator credentials | Refused; `db_checks` confirms the password is absent | ✅ `test_hardening.py`, `db_checks` 13/13 |
| **TC-18** | User signs in with a temporary password and calls a normal endpoint; later tries it after it expired | 403 "Password change required" until changed, denial logged; expired password refused with the generic 401 | ✅ `test_temporary_password_only_lets_the_user_change_it`, `test_expired_temporary_password_no_longer_signs_in` |

**Summary:** 10 passing, 4 partly, 4 planned. 131 automated tests pass today.

### 6.3 Entry and exit criteria

- **Every build:** all automated tests pass before a pull request is merged.
- **Each milestone:** `db_checks` passes 13/13 (or more as checks are added), and the threat model status is updated.
- **M6 (Week 7):** TC-01 to TC-18 pass; no unresolved high-severity finding from Bandit, pip-audit, gitleaks or ZAP (EM-08); RBAC matrix test shows 100% of unauthorised requests blocked and 0 false denials (EM-07).

---

## 7. Open questions for the mentor *(to confirm)*

1. Do these five roles match how the Radio back-office team actually works, or is a role missing (for example a read-only planning role)?
2. Should Data Analysts ever see precise coordinates, or is a 1 km grid enough for their work?
3. Are engineers responsible for particular regions (Capital, Muharraq, Northern, Southern)? If so, edits could be limited to the engineer's own region.
4. Is a four-eyes approval realistic for every correction, or only for high-severity fields?

---

*AI assistance: this draft was prepared with Claude from the approved proposal, the threat model and the current code. The author reviewed it.*

# Security Test Report

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Deliverable** | #10 Security Test Report with evidence (proposal, deliverables table) |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.3 draft, 13 October 2026 (figures of the full evaluation run on the laptop, 13 Oct) · 1.2, 13 October 2026 (F-14: stress test of the sheet check, before release) · 1.1, 11 October 2026 (F-13 and the incident record, section 7.9) |
| **Test period** | 27 September – 13 October 2026 |
| **Related documents** | `threat_model.md` (threats, findings, security requirements), `design_spec.md` (test plan, section 6), `evaluation.md` (measured results) |

## 1. Summary

The prototype was tested against the security requirements SR-01 to SR-16 of the threat model with
static analysis, dependency and secret scanning, an inspection of the running containers, a dynamic
scan with OWASP ZAP, an injection test of every read parameter, a role-by-endpoint access-control
test, database privilege checks, 29 abuse-case test cases and a hands-on walkthrough of the whole
workflow by role.

| Result | Figure |
|---|---|
| Findings raised during testing | **14** (1 High, 8 Medium, 5 Low): F-01 to F-14 |
| Findings fixed and retested | **14 of 14** (F-07 accepted with a short lock as residual; for F-13, alerting a person is a recommendation, section 9) |
| Security test cases passed | **29 of 29** (TC-01 to TC-29) |
| Security requirements met | **16 of 16** (SR-01 to SR-16) |
| Unauthorised requests refused | **125 of 125**; authorised requests wrongly refused: **0 of 110** |
| Injection requests | **1,260**: no server error, no echoed payload, no data returned, database unchanged |
| OWASP ZAP (21 read endpoints, signed in) | **0 high, 0 medium**; 1 low (reviewed, by design); 2 informational |
| Bandit, pip-audit, gitleaks, container hardening | **All PASS** |
| Database privilege checks (`db_checks`) | **47 of 47** |
| Automated tests | **328**: 323 passed and 5 skipped on the laptop (they need Nginx or Streamlit installed there) |

No high or medium finding is open. The exit criteria of milestone M6 (design spec, 6.3) were met on
5 October 2026.

## 2. Scope and rules of engagement

* **In scope:** the lab prototype on the author's laptop: Nginx, the FastAPI application, the Streamlit
  dashboard, the scheduled jobs, the migration service and PostgreSQL, started with Docker Compose.
* **Data:** synthetic only. No real Batelco record, site, landlord or phone number was used.
* **Authorisation:** every test targeted the author's own lab on `127.0.0.1`. No Batelco system and no
  third-party system was scanned.
* **Out of scope:** the host operating system and Docker itself, a compromised administrator (see the
  residual risk in section 9), physical security, and load or stress testing beyond the rate limits.

## 3. Test environment

| Item | Version |
|---|---|
| Laptop | Windows, Docker Desktop, Python 3.12.10 (the same version as the containers) |
| Containers | `python:3.12-slim`, `postgres:17-alpine`, `nginx:1.27-alpine`; Streamlit 1.65.0 |
| Scanners | Bandit 1.9.4, pip-audit 2.10.1, gitleaks 8.18.4 (`zricethezav/gitleaks`), OWASP ZAP 2.16.1 (`zaproxy/zap-stable`) |
| Test framework | pytest 9.1.1 with an in-memory database; the key tests were also run against PostgreSQL |

## 4. Method

| Technique | Tool | What it checks | Requirements |
|---|---|---|---|
| Static analysis (SAST) | Bandit | Dangerous patterns in the project's own code | SR-11 |
| Dependency analysis (SCA) | pip-audit | Known vulnerabilities in every requirement file **and** in the packages installed in the running containers | SR-15 |
| Secret scanning | gitleaks | Passwords and keys anywhere in the whole Git history | SR-14 |
| Container inspection | `tools/security_scan.py` (hardening) | Read-only file systems, dropped capabilities, `no-new-privileges`, limits, published ports | SR-16 |
| Dynamic scan (DAST) | OWASP ZAP API scan | Active attacks on the read endpoints through Nginx, signed in as an engineer | SR-10, SR-13 |
| Injection test | `tests/test_injection.py` | 18 payloads in each of the 70 query and path parameters of every read endpoint | SR-10, SR-11 |
| Access-control test | `tests/test_rbac.py` | Every role against every protected endpoint, compared with the RBAC matrix | SR-04, SR-05 |
| Database privileges | `python -m app.db_checks` | What the application's database account can and cannot do | SR-05, SR-09, SR-16 |
| Abuse cases | pytest, live checks | TC-01 to TC-29 (section 6) | all |
| Hands-on walkthrough | Swagger UI on the live lab | The whole workflow on the demo dataset, signed in as each role in turn: upload, validation, corrections, approval, publication, masking, integrity and audit checks | all |

The first four checks run with one command, `python -m tools.security_scan` (ZAP with `--zap`); the
figures in this report come from `python -m tools.evaluate` (`docs/evaluation.md`).

## 5. Findings and fixes

Each finding was fixed, covered by an automated test where possible, and retested.

| ID | Severity | Finding | How it was found | Fix | Retest |
|---|---|---|---|---|---|
| F-01 | **High** | The API container received the database superuser password | Threat-model review of the running build | A one-off `migrate` service holds the admin password; the API connects as `ran_app` | `test_hardening.py`; `db_checks` |
| F-02 | Medium | Validation errors echoed the submitted values, including the password | Manual test of `POST /auth/login` | Errors return field names only; rejected input is logged without values | `test_invalid_input_is_not_echoed_back` (TC-16) |
| F-03 | Low | `server: uvicorn` header revealed the stack | Response headers | Server header removed; security headers at Nginx | `test_proxy.py` |
| F-04 | Medium | Security events existed only in the container log | Threat-model review | Hash-chained, append-only audit table with anchors outside the database | `tests/test_audit.py` (TC-08, TC-09) |
| F-05 | Medium | No rate limit on sign-in | Threat-model review | Application limit (SlowAPI) and a second limit at Nginx | TC-13; 429 on the 7th fast attempt |
| F-06 | Medium | Secrets were environment variables | Threat-model review | Docker secrets as files, each service only its own | `tests/test_secrets.py`; `db_checks` |
| F-07 | Low | Anyone knowing a username can lock the account | Lockout test | Short lock, admin unlock, per-client limit, SB-01 and SB-03 detection | Accepted residual: a short lock |
| F-08 | Low | The revoked-token list never shrank | Threat-model review | Hourly clean-up of expired entries; a trigger keeps valid revocations | `tests/test_jobs.py`; `db_checks` |
| F-09 | Medium | A temporary password could stay a user's password forever | Manual test of the correction workflow | Temporary passwords must be changed first and expire after 24 h | TC-18 |
| F-10 | Medium | `cryptography` 46.0.7 had four published advisories | pip-audit | Upgraded to 50.0.2; containers audited too | `python -m tools.security_scan` |
| F-11 | Low | Heartbeat file in the shared `/tmp` folder (CWE-377) | Bandit B108 | Moved to a private folder (mode 700) | `test_jobs.py` |
| F-12 | Low | A number larger than 64 bits in an ID or offset caused a server error (500) | Injection test | Upper bound on every ID and offset (422) | `tests/test_injection.py` |
| F-13 | Medium | An unclean stop of the laptop left a line of the audit-chain anchor file as zero bytes; for six days no new anchor was stored and nobody was alerted | Hands-on walkthrough (`POST /audit/verify-chain`) | Damaged line removed after keeping a copy; anchors forced to disk; the problem is now named `anchor_file_damaged` with its line | `tests/test_audit.py`, `tests/test_behaviour.py`; live check (section 7.9) |
| F-14 | Medium | A crafted sheet (2,000 rows at one spot) kept the sheet check busy for 184 s and used 510 MB; a workbook could claim 16,384 columns | Stress test before `POST /sheets/check` was released | Each row reported once; distances, problems, rows and cells bounded (422 or 413); the size claim ignored. Now refused in about 8 s with 3 MB | `test_check_site_sheet.py`, `test_sheets_api.py` |

Full descriptions: threat model, section 7.

## 6. Security test cases

All 29 test cases pass. Detailed expected results and test names: design spec, section 6.2.

| ID | What was tried | Result |
|---|---|---|
| TC-01 | Five failed sign-ins | Account locked; event logged |
| TC-02 | Missing or expired token | 401, no data |
| TC-03 | Edited role claim, `alg: none`, another key | 401; logged |
| TC-04 | Analyst approves a correction or calls an admin endpoint | 403; denial logged (every role × every endpoint) |
| TC-05 | Analyst opens another user's correction (BOLA) | 404; no data |
| TC-06 | Intern calls data-management endpoints or reads sensitive fields | 403, or fields masked |
| TC-07 | Record changed directly in the database | Seal mismatch detected; alert raised |
| TC-08 | Audit event edited, deleted, cut off or rebuilt without the key | Chain verification reports the exact break |
| TC-09 | Application account tries to change or delete audit rows | Permission denied; trigger refuses even the superuser |
| TC-10 | Oversized, wrong-type or malformed upload | Rejected with a generic error; 413 before reading the body |
| TC-11 | Spreadsheet formula in an uploaded cell, later exported | Neutralised in the export |
| TC-12 | SQL injection and other payloads in every read parameter; OWASP ZAP | Treated as data; no leakage (section 7) |
| TC-13 | Burst of sign-in requests | 429; logged |
| TC-14 | Analyst reads a site and equipment | Coordinates and serial numbers masked |
| TC-15 | Admin changes a role, then tries to delete the log entry | Logged as a warning; deletion impossible |
| TC-16 | Invalid input | 422 with field names only; nothing echoed |
| TC-17 | API tries to use the administrator credentials | Not available in the API container |
| TC-18 | Temporary password used for normal work, or after 24 h | 403 "Password change required"; expired password refused |
| TC-19 | Publish records with blocking issues; database refuses one record | Held back with reasons and dependants; nothing orphaned |
| TC-20 | Publish a raw, outdated or already published run | 422 or 409; logged |
| TC-21 | Read, write in clear text, copy or swap encrypted serial numbers | Only ciphertext stored; clear text refused; swaps detected |
| TC-22 | Change trusted data with nobody watching; break the chain; restore a revoked token | Found by the hourly job; restore refused |
| TC-23 | Suspicious and normal changes in next month's upload | Every anomaly found, no normal change flagged; findings cannot be rewritten |
| TC-24 | Failed sign-ins, probing, self-approval, triage by the wrong role | One finding each; only the Auditor triages, never about themselves |
| TC-25 | Dashboard per role, old token after sign-out, formula text, browser script policy | Only allowed pages; 401 after sign-out; no foreign script |
| TC-26 | Exports by role, of a changed record, over the limit, five in a row | Masked for all; 403 for Intern and Admin; `mismatch` marked; SB-10 raised |
| TC-27 | Bandit, pip-audit and gitleaks | No unreviewed finding, no known vulnerability, no secret |
| TC-28 | Inspect every running container; write a file inside the API container | All hardened; "Read-only file system" |
| TC-29 | Site access and landlord details: gaps, masking, storage, corrections | Gaps found without showing values; encrypted at rest; masked by role |

## 7. Scan results

### 7.1 Static analysis: Bandit

9,310 lines of the project's own code: **0 medium or high, 0 low**. 25 findings were reviewed and
marked on their line with the reason (for example the seeded random generator of the synthetic data, file
names that look like passwords). A test fails if a new finding appears without a reviewed reason.

### 7.2 Dependencies: pip-audit

The first scan found **F-10** (`cryptography` 46.0.7). After the upgrade: **0 known vulnerabilities** in
`requirements.txt` (37 packages), `dashboard/requirements.txt` (36) and `requirements-dev.txt` (70),
and in the packages installed in the running `api` (37) and `dashboard` (36) containers. The containers
are audited too because they can hold sub-dependency versions the files do not pin.

### 7.3 Secrets: gitleaks

The whole Git history (80 commits) was scanned offline and redacted: **no secret found**. The allowlist
names only invented test values, and a test fails if an allowlist entry no longer matches anything.

### 7.4 Container hardening

All six containers (`api`, `dashboard`, `db`, `jobs`, `migrate`, `proxy`): read-only file systems with
small in-memory folders only where needed, all Linux capabilities dropped (the database and Nginx keep
only the five and four their official start-up scripts need), `no-new-privileges`, memory and process
limits, rotated logs; only Nginx publishes ports, on `127.0.0.1`. A live write attempt in the API
container failed with "Read-only file system".

### 7.5 Dynamic scan: OWASP ZAP

ZAP 2.16.1 ran an active API scan through Nginx against the 21 read endpoints, signed in as a RAN
Engineer. The token is passed through an environment variable, never on the command line, and is
revoked when the scan ends.

| Risk | Alerts | Disposition |
|---|---|---|
| High | 0 | |
| Medium | 0 | |
| Low | 1: unexpected content type on the `/exports` endpoints | **By design**: exports return CSV files (`text/csv`), not JSON. Recorded as reviewed in the scan tool |
| Informational | 2 | 4,780 attack requests were answered with a client error (4xx), which is the intended refusal; a note on cache headers (the API answers already send `Cache-Control: no-store`) |

### 7.6 Injection test

18 payloads (SQL injection including time-based and `UNION`, script, path traversal, template
expressions, header injection, a null byte, huge and malformed numbers, 5,000 characters) were sent to
each of the 70 query and path parameters of every read endpoint, as a role allowed to call it:
**1,260 requests**, no server error, no payload echoed, nothing matched, and the database and audit
chain unchanged. The same run against PostgreSQL gave the same result. It found **F-12**.

### 7.7 Access control

The test calls every protected endpoint as each of the five roles and compares the answer with the RBAC
matrix in the design document: **235 checks**, **125 of 125** unauthorised requests refused (403) and
**0 of 110** authorised requests wrongly refused. New endpoints are included automatically.

### 7.8 Database privileges

`python -m app.db_checks` connects as the application account and tries what it must and must not do:
**47 of 47** as expected. For example: changing raw data, deleting audit events or seals, dropping
tables, creating roles and reading password hashes are refused; storing a self-approved correction or a
clear-text serial number, access note or landlord phone is refused by database constraints; adding audit
events and recording triage decisions are allowed.

### 7.9 Incident record: damaged anchor file (F-13)

| Step | What happened |
|---|---|
| Detection | 11 Oct, walkthrough step B14: `POST /audit/verify-chain` as the Auditor answered `valid: false`, `truncated`, first bad event `-1` |
| Analysis | `-1` is what the check reports for an unreadable line of the anchor file. Line 18 of `/anchors/chain_anchors.jsonl` held 198 zero bytes; the file was last changed on 5 Oct at 12:39 UTC. `docker compose logs jobs` showed `audit_chain_broken` every hour. The 5,291 events and the 18 anchors in the database were intact, so no event had been changed, removed or cut off |
| Cause | The anchor was written but not forced to disk; the laptop or Docker stopped before the data reached it (the laptop was rebooted on 5 Oct, see DC-17), and the file system kept the reserved space as zeros. Not an attack: an attacker would write a believable line, not zeros |
| Impact | The check anchors only an intact chain, so for six days no anchor was stored and cutting off the newest events would not have been detected. The hourly ERROR and the SB-09 finding were recorded, but no person was alerted |
| Evidence | A copy of the damaged file was kept outside the lab, with its SHA-256, before any change |
| Recovery | Only the damaged line was removed (17 of 18 lines kept). The next check: `valid: true`, 5,301 events, 37 anchors, new anchor at event 5,399 |
| Lessons and fixes | Every anchor is now forced to disk (`fsync`). An unreadable line is reported as `anchor_file_damaged` with its line number in the API, the log, the SB-09 finding and the dashboard (before, bytes that are not text even caused a server error). Detection alone is not enough: an ERROR must reach a person (recommendation 6) |
| Retest | 12 Oct: after the laptop was shut down and started again, the scheduled job verified the chain and anchored it (`valid=True`); the Auditor's check from the dashboard: "Chain intact: 5,381 events". The SB-09 finding raised by the job on 5 Oct had stayed open for seven days; the Auditor confirmed it on 12 Oct with a note pointing to this record |

## 8. Limitations of the testing

* **One tester, own lab:** no independent penetration test was carried out.
* **ZAP covered the read endpoints only.** Write endpoints were left out so the scan would not fill the
  database; they are covered by the input-validation, upload, correction and publication tests.
* **The dashboard** was checked with tests of its script policy and in a browser, not with ZAP.
* **Denial of service** was tested only through the rate and size limits, not with load tests.
* **Lab certificate** is self-signed; a company CA certificate is needed in production.
* **Synthetic data:** the results show that the controls work as specified, not how the anomaly
  thresholds would perform on real Batelco data.

## 9. Residual risk and recommendations

An attacker with full control of the host and the keys could defeat any software-only control. Before
any production use, the following are recommended:

1. Keep the keys in a hardware or cloud key store (HSM or KMS) instead of files on the host.
2. Store the audit-chain anchors outside the server, for example in write-once storage.
3. Use a certificate from the company CA, and the company's identity provider for sign-in.
4. Commission an independent penetration test, including the write endpoints and the dashboard.
5. Run `python -m tools.security_scan` (with `--zap`) on every change, and rebuild the images regularly
   to pick up security updates of the base images.
6. Send ERROR events (a broken audit chain, integrity alerts) to the company's monitoring (SIEM) so that a
   person is alerted and responds. In the lab an hourly ERROR went unnoticed for six days (F-13).

## 10. How to reproduce

```powershell
docker compose up --build -d
docker compose exec api python -m app.db_checks          # 47 database privilege checks
.venv\Scripts\python -m pytest -q                         # all automated tests
.venv\Scripts\python -m tools.security_scan               # Bandit, pip-audit, containers, gitleaks
.venv\Scripts\python -m tools.security_scan --zap         # adds OWASP ZAP (about 10 minutes, signed in)
.venv\Scripts\python -m tools.evaluate                    # every figure, written to reports/evaluation.md
```

---

*AI assistance: this report was compiled with Claude from the project's test results, scan output,
threat model and worklog. The tests were run and the results checked by the author.*

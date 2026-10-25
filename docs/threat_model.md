# D2 – Threat Model and Security Architecture

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Hussein Abdullah (202204456) |
| **Version** | 0.32 draft, 25 October 2026 (backup and restore practised, T-52, R-S19, TC-40; F-22: a first installation stopped at migration 0010; F-23: backups not ignored by Git) · 0.31, 25 October 2026 (F-21: a RAN Guard update stopped while its watcher was running) · 0.30, 25 October 2026 (links checked without opening them, phase 4: link check, T-45 and SR-18 done, R-S18; machine learning beside the rules, phase 5; F-20 found by the dependency scan) · 0.29, 25 October 2026 (intrusion detection with Suricata, phase 3: network sensor, DF-16, DF-17, T-47, F-19, R-S17, SR-19 done) · 0.28, 22 October 2026 (network phase 1 with Nmap and Wireshark: T-46, F-18, SR-19 in part) · 0.27, 20 October 2026 (RAN Guard on the staff computers and its reports: DF-14, DF-15, TB-6, T-44, T-45, T-48 to T-51, SR-17 to SR-19, F-15 to F-17, R-S15 and R-S16; T-46 and T-47 are kept for the network phases of `cyber_tools_plan.md`) · 0.26, 13 October 2026 (any sheet can be checked through the API and the dashboard, DF-13 and T-43; F-14: a crafted sheet could keep the checker busy, found by a stress test before release and fixed) · 0.25, 11 October 2026 (F-13: damaged anchor file found in the hands-on walkthrough and fixed; figures of the full evaluation run; ZAP done; pseudonymisation key not built. Test results: `security_test_report.md`) |
| **Review** | Milestone M2, 7 October 2026 (mentor and academic supervisor) |
| **Method** | Data-flow diagram + STRIDE per element (Shostack, 2014), risk rating by likelihood × impact |

This is a *living document*. Version 0.2 records the first three findings as fixed. It describes the prototype as it is built on the date above and is updated at each milestone (M3, M4 and M6) so that every control can be traced to a threat, a requirement and a test.

---

## 1. Scope and assumptions

**In scope:** the prototype running in the isolated Docker lab on the student workstation: API, database, command-line tools, synthetic data files, secrets, logs and the private Git repository.

**Out of scope:** Batelco production systems and networks (never accessed or scanned), physical security, and hardening of the host operating system beyond the Docker configuration.

| ID | Assumption |
|---|---|
| A1 | The workstation is patched, protected by its own login, and used only by the student. |
| A2 | Only the student has Docker and host access (the "administrator" in this model). |
| A3 | All data is synthetic. Controls are still designed and tested as if the data were real, so the prototype could be adopted without redesign. |
| A4 | Single-node deployment; high availability is not a goal of the prototype. |

---

## 2. System components

| Component | Description | Status (28 Sep) |
|---|---|---|
| User / browser | One of five roles (Admin, RAN Engineer, Data Analyst, Auditor, Intern) using a browser or API client | Built |
| FastAPI application | Authentication, validation and (later) RBAC, integrity and audit | Built (auth) |
| PostgreSQL 17 | Schemas `staging` (raw, insert-only), `core` (validated), `app` (users, revoked tokens), `audit` (append-only evidence) | Built |
| CLI tools | `alembic` (migrations), `app.loader`, `app.users`, `app.db_checks`, run with `docker compose exec` | Built |
| Synthetic data files | CSV files in `./data`, mounted read-only into the API container | Built |
| Secrets | Docker secret files (`secrets/` on the host, `/run/secrets` in containers); each service gets only its own | Built |
| Security log and audit chain | Every security event in the container log (`ran_security`) and in the hash-chained `audit.audit_event` | Built |
| Nginx reverse proxy | The only published service: TLS 1.2/1.3, security headers, rate limiting | Built |
| CSV exports | `GET /exports/…`: files that leave the system, always masked, formula text neutralised, logged | Built (5 Oct) |
| Streamlit dashboard | Role-based pages served by Nginx at `/dashboard/`; calls the API with the signed-in user's token; no secret, volume, port or database access | Built (5 Oct) |
| Scheduled jobs | `jobs` container: hourly integrity check, audit-chain anchoring and clean-up of expired revocations; anomaly runs W6 | Built (anomalies W6) |
| Anchor store | Separate volume (`anchors`) holding audit-chain checkpoints, written by the API and the jobs | Built |
| RAN Guard | Windows program on the staff computers (`backend/guard`, `RAN Guard.exe`): scans a file before it opens (real type, macros, content rules, Windows Defender) from the right-click menu, on a double-click and when a download finishes; per-user install | Built (19 and 20 Oct) |
| Guard reports | `POST /guard/reports` with a device token: every blocked or suspicious file becomes an event in the audit chain and a row on the dashboard's Blocked files page | Built (20 Oct) |
| Link check | `backend/quality/links.py`: judges a link on its text alone and never opens it (BLOCK, WARN or ALLOW); used by the sheet check (SG-04, SG-05), by RAN Guard for the links inside Office files and Internet shortcuts, and by RAN Guard's Check a link window | Built (25 Oct) |
| Network sensor (Suricata) | Suricata 8.0.7 in Docker (`tools/ids_scan.py`) with the ET Open rules and the lab's own (`infra/suricata/ran-lab.rules`): offline on saved captures with no network, or live on demand inside Nginx's network, where the traffic to the API is plain HTTP; its alerts are imported into the audit chain (`app.ids_import`) and become findings SB-11 | Built (22 and 25 Oct) |

---

## 3. Data-flow diagram and trust boundaries

Solid lines exist today; dashed lines are planned. GitHub renders this diagram automatically.

```mermaid
flowchart LR
    subgraph Z1["Workstation - untrusted client"]
        USER(["User - 5 roles"])
        BROWSER["Browser or API client"]
    end

    subgraph Z2["Docker lab - internal network"]
        PROXY["Nginx reverse proxy<br/>TLS 1.2/1.3, headers, rate limit"]
        DASH["Streamlit dashboard<br/>pages by role, no secrets"]
        API["FastAPI application<br/>auth, validation, RBAC"]
        JOBS["Scheduled jobs<br/>integrity check, chain anchor,<br/>token clean-up"]
        IDS["Suricata sensor<br/>on demand, in Nginx's network"]
        ANCH[/"Anchor file<br/>separate volume"/]
        subgraph Z3["Data store"]
            DB[("PostgreSQL<br/>staging, core, app, audit")]
        end
    end

    subgraph Z4["Host and administrator"]
        ADMIN(["Administrator"])
        FILES[/"Synthetic CSV files<br/>./data read-only"/]
        SECRETS[/"Docker secrets<br/>one file per secret"/]
        LOGS[/"Container logs<br/>security events"/]
    end

    GIT[("GitHub<br/>private repository")]

    USER --> BROWSER
    BROWSER -->|"DF-1 login, DF-3 requests over HTTPS (TB-1)"| PROXY
    PROXY -->|"DF-2 token, responses"| BROWSER
    PROXY --> API
    PROXY --> DASH
    DASH -->|"DF-10 user's token"| API
    API <-->|"DF-4 SQL (TB-3)"| DB
    JOBS <-->|"DF-9 (TB-3)"| DB
    API --> ANCH
    JOBS --> ANCH
    ADMIN -->|"DF-5 CLI (TB-4)"| API
    FILES -->|"DF-6 CSV (TB-2)"| API
    FILES -->|"DF-13 sheet to check (TB-2)"| API
    SECRETS -->|"DF-7 (TB-4)"| API
    SECRETS --> JOBS
    API -->|"DF-8 security events"| LOGS
    PROXY -->|"DF-16 copy of the Nginx-API traffic"| IDS
    IDS -->|"DF-17 alerts through ./data/suricata, imported (TB-4)"| API
    API -->|"DF-12 CSV export (TB-5)"| BROWSER
    ADMIN -->|"DF-11 git push (TB-5)"| GIT
```

### 3.1 Data flows

| ID | Flow | Data | Crosses |
|---|---|---|---|
| DF-1 | Browser → API `POST /auth/login` | Username, password | TB-1 |
| DF-2 | API → browser | Access token (JWT), responses, errors | TB-1 |
| DF-3 | Browser → API with `Authorization: Bearer` | Token, requests for RAN data | TB-1 |
| DF-4 | API ↔ PostgreSQL | SQL with bound parameters, as `ran_app` | TB-3 |
| DF-5 | Administrator → API container | Migrations, data load, user creation | TB-4 |
| DF-6 | CSV files → loader | Untrusted file content | TB-2 |
| DF-7 | Secrets → containers | Each container's own keys and passwords, as files under `/run/secrets` | TB-4 |
| DF-8 | API → container log | Security events (never passwords or tokens) | — |
| DF-9 | Jobs ↔ PostgreSQL | Integrity checks and alerts, chain anchors, clean-up of expired revocations (anomaly runs W6), as `ran_app` | TB-3 |
| DF-10 | Dashboard → API | The signed-in user's token and the client address recorded by Nginx; answers for that user only (masked by the API) | TB-1 (relayed) |
| DF-11 | Workstation → GitHub | Source code and documentation only | TB-5 |
| DF-12 | API → browser → user's computer | CSV exports (masked, neutralised); once saved, outside every control of the system | TB-1, TB-5 |
| DF-13 | Browser or dashboard → API `POST /sheets/check` | One department sheet (.xlsx or .csv, any name and layout), checked in memory and never stored; the answer lists its problems | TB-1, TB-2 |
| DF-14 | E-mail, browser or shared folder → staff computer → RAN Guard → the file's usual program | Any file arriving on a computer; opened only after a scan that allowed it, and only if unchanged since | TB-6 |
| DF-15 | RAN Guard → API `POST /guard/reports` | Device token; SHA-256, real type, extension, verdict and reason codes (never the file name or content), over TLS to the pinned lab certificate | TB-1, TB-6 |
| DF-16 | Nginx ↔ API (plain HTTP inside Docker's `edge` network) → Suricata sensor | A copy of the packets, read only; Suricata's results (`eve.json`: addresses, URLs, status codes, alerts) are written to `data/suricata` on the host, outside Git | — (inside the lab) |
| DF-17 | `data/suricata/<name>/eve.json` → API container (read-only mount) → audit chain, started by the administrator (`docker compose exec api python -m app.ids_import <name>`) | Rule number and name, the two addresses and the time of each group of alerts; never a payload, a cookie or a header | TB-4 |

### 3.2 Trust boundaries

| ID | Boundary | Why it matters |
|---|---|---|
| TB-1 | User browser ↔ lab | Everything the client sends is untrusted: identity must be proven and every input validated. |
| TB-2 | Dataset files → ingestion | Files may be malformed, oversized or contain payloads. |
| TB-3 | Application ↔ database | The API must hold only the privileges it needs; the database must defend itself (constraints, grants). |
| TB-4 | Host / administrator ↔ containers and secrets | Whoever controls the host controls the secrets; keys must be separated and kept out of the database. |
| TB-5 | Lab ↔ outside world | Nothing sensitive may leave: no secrets, data, tokens or screenshots with credentials in Git or reports. |
| TB-6 | Outside files → staff computer | A file from outside may carry content that runs as the user the moment it is opened, long before the framework sees it. |

---

## 4. Assets

| ID | Asset | Main property | Where it lives |
|---|---|---|---|
| AS-1 | RAN records and their relationships | Integrity, availability | `staging`, `core` schemas |
| AS-2 | User credentials | Confidentiality | `app.users.password_hash` (Argon2id only) |
| AS-3 | Access tokens | Confidentiality | Client memory; revoked IDs in `app.revoked_tokens` |
| AS-4 | Secrets and keys (JWT key, DB passwords, record seal, audit chain and data encryption keys; later a pseudonymisation key) | Confidentiality, integrity, availability (losing the data key makes encrypted fields unreadable) | Docker secrets (`secrets/` folder on the host, `/run/secrets` in containers) |
| AS-5 | Security and audit evidence | Integrity | Container log now; audit tables and anchors from W5 |
| AS-6 | Exports, reports and screenshots | Confidentiality | Workstation, reports, GitHub |
| AS-7 | Source code and dependencies | Integrity | GitHub repository, Docker image |
| **AS-8** | Site access information and landlord details (personal data under Bahrain's PDPL, Law No. 30 of 2018) | Confidentiality | `staging.sites`, `core.sites` and correction requests, encrypted; invented values only in the lab |

## 5. Threat actors

| ID | Actor | Capability |
|---|---|---|
| TA-1 | External attacker | Reaches the API over the network (in a real deployment, the corporate network) |
| TA-2 | Curious or malicious user with a valid low-privilege account | Intern or Data Analyst trying to see or change more than allowed |
| TA-3 | Attacker holding stolen credentials or a stolen token | Acts as a real user |
| TA-4 | Privileged insider | Admin role, or direct database / host access |
| TA-5 | Malicious data supplier | Crafts the content of an imported file |
| TA-6 | Supply-chain attacker | Compromises a library or base image |

---

## 6. STRIDE analysis

Risk is rated **before** controls using the matrix in Section 8. Status words: **done** (implemented and tested), **fixed** (a finding from Section 7 that has been closed), **W*n*** (planned week).

### 6.1 Spoofing

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-01 | DF-1 login | Online password guessing or credential stuffing against one account | Argon2id hashes; 15+ character policy with common-password block; lockout after 5 failures for 15 min; rate limit of 10 login attempts per minute per client (done, tested); second limit in Nginx (done); failed sign-in bursts reported as findings (SB-01, done) | SR-01, SR-03 · TC-01, TC-13, TC-24 | M/H **High** |
| T-02 | DF-1 login | Password spraying: one common password tried against many usernames, staying under the per-account lockout | Common passwords blocked; per-client rate limit counts every username (done, `test_spraying_many_usernames_is_also_limited`); failed sign-ins on five or more accounts within 10 minutes reported as a spraying finding (SB-02, done) | SR-03 · TC-13, TC-24 | M/M **Med** |
| T-03 | DF-3 token | Forged token: `alg: none`, algorithm swap, edited role claim, or signed with another key | Algorithm fixed to HS256; signature, expiry, issuer, audience and required claims checked; secret ≥ 32 characters; role always read from the database (done, 5 tests) | SR-02 · TC-03 | M/H **High** |
| T-04 | DF-2, DF-3 | Stolen or replayed token (from browser, screenshot, log or network) | 15-minute expiry; logout revokes the token by `jti`; tokens never logged; a password change or admin reset ends every older session (done). HTTPS only through Nginx (done) | SR-02, SR-08 · TC-02 | M/H **High** |
| T-35 | `app.revoked_tokens` | Someone with the application's database account removes the revocation of a stolen, logged-out token to make it work again, using the DELETE right the clean-up job needs | The clean-up removes only entries whose token has expired anyway (5-minute margin); a database trigger refuses to delete, change or truncate the revocation of a token that is still valid, even for the superuser; `ran_app` has no UPDATE (done, 1 test, `db_checks`, live check on PostgreSQL) | SR-02 · TC-22 | L/H **Med** |
| T-05 | DF-1 login | Username enumeration through different messages or response times | One generic message; dummy Argon2 check for unknown and locked users (done, tested) | SR-13 | M/L **Low** |
| T-41 | DF-10 | The dashboard relays sign-ins for many people, so the API could count them all as one client (one person's failures blocking everyone) or a user could send a made-up address to escape the per-client limit; dashboard sign-ins also do not pass the Nginx login limit | Nginx overwrites `X-Forwarded-For` with the browser's real address; the dashboard passes only that value to the API, so the API's limit, lockout and security log see the person (done, tested). Lockout and SB-01/SB-02 apply as for any client. The missing Nginx layer for dashboard sign-ins is accepted: the API's own limit still applies | SR-03 · TC-13, TC-25 | M/M **Med** |
| T-32 | DF-1 login | Someone who saw a temporary password (the admin who reset it, or a shoulder-surfer) signs in as that user, for example to approve a correction under an engineer's name and defeat the four-eyes rule | **Fixed (F-09):** a temporary password only allows changing it (403 on every other endpoint), cannot be kept as the new password, and expires after 24 hours; resets are logged as admin actions (done, 4 tests, live check on PostgreSQL) | SR-01, SR-05 · TC-18 | M/H **High** |
| T-06 | DF-4 database | Direct login to PostgreSQL with a guessed or default password | No published database port; generated unique passwords; no default credentials (done). Docker secrets (W5) | SR-08, SR-16 | L/H **Med** |
| T-48 | DF-15 reports | Someone forges reports to fill the Blocked files page with false alarms or to hide a real one, or uses a stolen device token for something else; a fake server collects the reports | Device token signed for its own audience and scope (`ran-guard-device`, `guard:report`): it opens no user endpoint and a user token cannot report; the device name must match the token; only an Admin enrols and revokes computers, both logged; reports take closed lists and strict patterns only (`extra=forbid`), so no free text reaches the chain; 60 reports a minute per client. On the computer the token is kept encrypted with DPAPI and only the framework's own certificate is trusted (pinning) (done, 18 tests, TC-31). Accepted for the lab: one signing key for user and device tokens, no per-device key rotation | SR-02, SR-07, SR-17 · TC-31 | M/M **Med** |

### 6.2 Tampering

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-07 | API → `core` | Unauthorised role changes RAN records through the API | No endpoint edits `core` directly: records reach it only through publication (Engineer only, `core:publish`) of approved corrections; central deny-by-default RBAC; CHECK constraints reject invalid values (done, tested) | SR-04 · TC-04, TC-05 | M/H **High** |
| T-08 | `core` tables | Records changed directly in the database, bypassing the API | `ran_app` has no DDL, DELETE or TRUNCATE (done, `db_checks`). HMAC-SHA256 seal per record made at publication with a key the database never holds; checked by sweep (Admin, Auditor), **automatically every hour by the scheduled job**, and on every read; mismatch, unsealed, missing and unknown-key alerts, logged (done, tests, live check: a superuser change was found by the scheduled check within a minute when the interval was set to 1 minute). Key as Docker secret (done) | SR-06 · TC-07, TC-22 | M/H **High** |
| T-09 | `staging` tables | Raw imported data edited to hide what was originally received | Staging is insert-only for `ran_app`: UPDATE, DELETE and TRUNCATE refused (done, `db_checks`) | SR-16 | L/M **Low** |
| T-10 | DF-8 evidence | Security or audit evidence altered or deleted | `audit` schema is append-only: `ran_app` has INSERT and SELECT only, and a trigger refuses UPDATE, DELETE and TRUNCATE even for the superuser (done, `db_checks`). **Fixed (F-04):** every security event in a hash chain with its own key; the chain head anchored in the database and on a separate volume, by `POST /audit/verify-chain` and **every hour by the scheduled job**, which logs an ERROR if the chain is broken (done, tests, live check). A damaged line of the anchor file is reported with its line number and every anchor is forced to disk (F-13, 11 Oct) | SR-07 · TC-08, TC-09, TC-22 | M/H **High** |
| T-11 | DF-6 files | Malicious file: formula payload, wrong structure, oversized | Same checks for command line and upload: exact file names (path parts ignored, nothing saved to disk), exact headers, UTF-8 text only, no binary data, 50 MB and 500,000-row limits, content stored as text and never executed, error messages never repeat file content (done, 14 tests). **Exports neutralise formula text** (leading apostrophe for `=`, `+`, `-`, `@`, also after spaces or full-width, and for a leading tab or line break); a formula typed into an uploaded site name is only text in the exported file (done, TC-11) | SR-10, SR-12 · TC-10, TC-11 | M/M **Med** |
| T-12 | DF-3, DF-4 | SQL injection through parameters or file content | SQLAlchemy Core with bound parameters only; no SQL text built from input; every parameter typed, bounded or matched against a pattern or a fixed list (done). Bandit: no finding (done). **Injection test:** 18 payloads in each of the 70 query and path parameters of every read endpoint, as a role allowed to call it, 1,260 requests: no server error, no echo, no record matched, database and audit chain unchanged; the same run live on PostgreSQL gave the same result (done, 5 Oct; found F-12). OWASP ZAP API scan, signed in, read endpoints only (`--zap`): first run on the laptop, 5 Oct, attacked the 21 read endpoints of an engineer with no medium or high alert (one low alert, the CSV exports, accepted by design; 4,780 attack requests refused with a 4xx answer) | SR-11 · TC-12 | M/H **High** |
| T-13 | Build | Compromised or vulnerable dependency or base image | Every direct dependency pinned to one version (tested); official slim image (done). `pip-audit` on every requirement file **and on the packages actually installed in the running containers** (the unpinned sub-dependencies too); found and fixed F-10 (done, 5 Oct). Base-image scanning and hash-locked sub-dependencies remain open | SR-15 · TC-27 | L/H **Med** |
| T-14 | API container | Code running inside the API uses the administrator password to change schemas, roles or (later) audit triggers | **Fixed (F-01):** only the one-off `migrate` service holds the administrator password; the API gets an explicit list of variables and cannot run migrations (done, 4 tests + `db_checks`) | SR-05, SR-16 | M/H **High** |
| T-33 | DF-4 → `core` | Unchecked or unreviewed data enters the trusted `core` tables: a record with a blocking issue, a run published after the rules or the approved corrections changed (time-of-check/time-of-use), the same run published twice, or half a publication left behind after an error | Publication gate: every rule must state whether it blocks; blocked records and their dependants held back with reasons; publication refused (409, logged) if the catalogue fingerprint, approved corrections or result changed since the reviewed run, or if the run was already published; one transaction (all or nothing); `core` CHECK and foreign-key constraints as the last layer; publication records insert-only (done, 8 tests, `db_checks` 24/24, live check on PostgreSQL) | SR-04, NFR-04 · TC-19, TC-20 | M/H **High** |
| T-34 | Encrypted fields | Someone with database access copies a valid ciphertext from another record, swaps the old and proposed value of a correction (silently undoing it), or writes the clear value back to get around encryption | Each ciphertext is bound to its place (area, table, field, record, batch, old/proposed) as authenticated data, so a moved or swapped value cannot be decrypted; clear text is never accepted where a ciphertext is expected; such a record shows as `mismatch` in integrity checks and on read, and a dataset or correction with one is refused (409) and logged (`encrypted_value_rejected`) (done, 3 tests, live check on PostgreSQL) | SR-06, SR-09 · TC-21 | L/H **Med** |
| T-37 | DF-6 → `core` | Valid-looking but malicious or mistaken changes pass validation and reach the trusted data: a site moved, a decommissioned site revived, a serial number cloned onto another unit, an old export replayed, sites silently dropped, or a bulk change | Anomaly detection compares every upload with `core` before publication (AN-01 to AN-08, versioned catalogue with fingerprint); findings scored per site and logged as warnings when a site is High risk; runs and findings insert-only, only triage columns can change (done, 17 tests, `db_checks`, live check: 82 of 82 injected anomalies found, 0 of 121 normal changes flagged) | FR, SR-07 · TC-23 | M/H **High** |
| T-30 | Rule catalogue | Someone edits the rule catalogue to hide bad data (switch a rule off, loosen a threshold) | Catalogue kept in Git and changed only through a reviewed pull request; strict schema, invalid catalogue refused (fail closed); SHA-256 fingerprint and version written into every report (done, tested). Fingerprint stored in the audit log (W5) | SR-07, NFR-04 | L/H **Med** |
| T-40 | Dashboard page | Text from the data (a site name, a triage note, a log message) injects HTML or a script into another user's dashboard, which would then act with their token; or the page is framed to trick a click (clickjacking) | Nothing is rendered as raw HTML: metrics, tables and charts only (done, tested). Content policy: scripts only from the dashboard plus one inline Streamlit line pinned by its hash; no `unsafe-inline`/`unsafe-eval` for scripts, nothing from other sites, `frame-ancestors 'none'`, `object-src 'none'` (done, tested; no blocked script in a browser). Inline styles allowed because Streamlit needs them (accepted: styles cannot run code). Streamlit XSRF protection on | SR-13 · TC-25 | M/H **High** |
| T-50 | RAN Guard on a computer | Malware or a user switches RAN Guard off, edits its rules or the program files (a per-user install is writable by that user), or removes its start at sign-in; the same `Run` key RAN Guard uses is where malware makes itself start again (MITRE ATT&CK T1547.001) | Installed per user with a quoted path; visible by name in Task Manager and Settings; removed cleanly on uninstall; a missing rules file stops the scan instead of passing the file; every start and error written to its log (done). Accepted for the lab: a per-user install cannot protect itself from its own user. Production: install per machine with company software distribution so only administrators can change it, and sign `RAN Guard.exe` with the company's code-signing certificate | SR-17 | M/M **Med** |

### 6.3 Repudiation

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-15 | API | A user denies logging in or making a change | Every security and data event (logins, uploads, runs, corrections, approvals, publications, integrity checks) is written to the hash-chained audit log with the username and UTC time; the chain proves the record was not changed afterwards (done, tested) | SR-07 · TC-08, EM-06 | M/M **Med** |
| T-16 | Corrections | A user approves their own correction, or edits a proposal after it was approved | Four-eyes rule checked by the API and by a database constraint; the API may change only the decision columns, so a proposal cannot be edited; every attempt logged (done, tested, `db_checks`) | SR-05 · TC-15 | M/M **Med** |
| T-36 | Scheduled jobs | The scheduled checks stop without anyone noticing, or a person makes their actions look like the system's in the audit log | Jobs act as `system:jobs`, a name no account can have (`:` is refused by the API and the command line); every run logged as `job_finished` or `job_failed`; a heartbeat health check marks the container unhealthy and Docker restarts it; each check is recorded with its time (`GET /integrity/checks`) (done, tests, live check) | SR-06, SR-07 · TC-22 | L/M **Low** |
| T-38 | Audit log | An insider misuses legitimate access slowly enough that no single event stands out: exploring what they can reach, trying to approve their own work, two colleagues approving each other's corrections, sensitive actions at night, dismissing anomaly findings in bulk | Behaviour analysis of the whole audit log every hour (SB-04 to SB-08) with per-user risk for Admins and Auditors; findings insert-only and never duplicated; triage by an Auditor only and never about themselves (API check and database constraint, SoD-6) (done, 13 tests, `db_checks`, live check) | SR-05, SR-07 · TC-24 | M/H **High** |
| T-47 | DF-16 network | An attack on the lab is never recorded because the application does not log what it looks like: requests for the API's documentation (the map of every endpoint), guessing of paths (a series of 404 answers), password guessing with a user name that does not exist (no detector reports it, F-19), a port scan of the computer | Suricata 8.0.7 with the ET Open rules and six rules of the lab (`infra/suricata/ran-lab.rules`): offline on the captures of phase 1, with no network, and live on demand inside Nginx's network, after TLS, where the traffic to the API is plain; the sensor is given `NET_ADMIN` to read the network interface, `no-new-privileges`, no published port, its rules read-only, 2 GB of memory and 200 processes; each of the three scripted scenarios raised its alert (EM-14 met, 22 Oct). Its alerts enter the hash-chained audit log as `ids_alert` events written by `system:ids` and become findings SB-11 on the Security page next to the application's own; a second import adds nothing, and Suricata's own stream events are left out (done 25 Oct). Accepted for the lab: the sensor runs only when started; behind the proxy every client has Nginx's address, so a rule counts all users together; unlike the lab's services, the sensor keeps Docker's default capabilities, because the image's start script changes file owners and its user (narrowing them is a recommendation); someone who can write to `data/suricata` on the host can add a false network alert (each finding is a lead, triaged by an Auditor) | SR-07, SR-19 · TC-36, TC-37 | M/M **Med** |

### 6.4 Information disclosure

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-17 | DF-2 | Error responses reveal internals: stack traces, database details, validation rules or echoed input | Generic 401 and 503 messages, no stack traces (done, tested). **Fixed (F-02):** validation errors return field names only, never values or rules (done, 3 tests) | SR-13 | M/M **Med** |
| T-18 | DF-2 | Technology fingerprinting through the `server` header, `/docs` or `/openapi.json` | Documentation pages off unless `ENABLE_DOCS=true` (done). **Fixed (F-03):** no `server` header from the API; Nginx hides its version (`server_tokens off`). Security headers on every answer: HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, strict CSP (done, tested) | SR-13 | M/L **Low** |
| T-19 | DF-7 secrets | Secrets leaked through Git, the image, logs or the process environment | `.env` and `secrets/` excluded from Git and image; `SecretStr`; passwords and tokens never logged; **Fixed (F-06):** every password and key is a Docker secret file under `/run/secrets`, given only to the containers that need it, never an environment variable (done, 11 tests, `db_checks`). gitleaks over the whole history: 58 commits, no secret (done, 5 Oct) | SR-14 | M/H **High** |
| T-20 | `staging`, `core`, corrections | Precise coordinates, serial numbers, site access notes or landlord details (AS-8) seen by roles that do not need them, or read straight from the database, a backup or a stolen disk | Masking by role on the server for corrections, sites and equipment; report messages rounded to about 1 km; only Engineers may propose sensitive values (done, tested). **Serial numbers encrypted at rest** with AES-256-GCM in the API in every table that holds them (raw uploads, correction requests, `core`); the database never sees the key or a clear value; CHECK constraints make the database refuse clear text, even from the superuser (done, 12 tests, `db_checks`, live check on PostgreSQL). Coordinates are masked but not encrypted (DC-14). **Access notes and landlord details** (DC-20): encrypted the same way in every table, refused in clear text by the database, full only for Engineers, `(provided)`/`****1234` for other roles, hidden from Interns, masked in every export, never repeated in a validation message (done, 5 tests, `db_checks` 47/47). Accepted: a ciphertext's length shows roughly how long the value is (AES-GCM does not pad) | SR-09 · TC-06, TC-14, TC-21 | M/M **Med** |
| T-21 | DF-1 to DF-3 | Credentials and tokens captured on the network | HTTPS only through Nginx: TLS 1.2 and 1.3 with forward-secret AEAD ciphers; plain HTTP only redirects; TLS 1.0 and 1.1 refused by the server; the API itself is no longer published; Nginx bound to 127.0.0.1 (done, tested live). Lab certificate is self-signed; a company CA certificate in production | SR-08 | L/H **Med** |
| T-22 | TB-5 | Data leaked through exports, reports, screenshots or Git | Synthetic data only; `data/` and `*.csv` excluded from Git; screenshots reviewed (done). Dashboard: table downloads off, formula text neutralised on screen (done). **Exports always masked for every role** (coordinates about 1 km, `****1234`), only for roles with `data:export`, at most 50,000 rows, each one logged (done, TC-26). See T-42 | R-S5 | M/H **High** |
| T-39 | Dashboard | One user's data shown to another through a shared cache in the dashboard process, or the token stolen from the browser; a role sees more on the dashboard than through the API | No Streamlit cache used, so answers are never shared between sessions; the token is kept only in the tab's server-side session, never in a cookie or browser storage; refreshing ends the dashboard session and *Sign out* revokes the token; the dashboard reads only through the API with the user's token, so roles and masking are the API's; error details off; table downloads off (done, tested). The container has no secret and cannot reach the database (done, tested) | SR-04, SR-09 · TC-25 | M/H **High** |
| T-42 | DF-12 exports | An insider with a legitimate role extracts the data in bulk (to take it to a new employer, or by mistake into a shared folder); once a file is saved, no role check, masking or log applies to it | Exports always masked, also for engineers; separate `data:export` permission (not Intern, not Admin) plus the read permission of the data; row limit; every export logged in the chain with its filters and row count, never the data; five exports within 30 minutes reported (SB-10) and exports at night counted (SB-07) (done, TC-26). Accepted: a person may still keep masked files; the log shows who exported what and when | SR-07, SR-09 · TC-26 | M/M **Med** |
| T-45 | DF-14 links in files | A link inside an Office file points to a network share (`\\server\share` or `file://server/...`): opening it makes Windows send the user's sign-in hash to that server (forced authentication, MITRE ATT&CK T1187); or a look-alike web link leads to a fake sign-in page | Content rule `RAN_Network_Share_Link` blocks a file with such a link, found in every unpacked part (done, TC-30). Every link is judged on its text alone and never opened, so the check cannot be used to reach internal addresses (server-side request forgery) or to tell an attacker that a link was opened (`backend/quality/links.py`, done 25 Oct): schemes other than https, http and mailto are blocked (deny by default: `javascript:`, `data:`, `file:`, and the Windows program handlers such as `ms-msdt:` and `search-ms:`), so are network shares and names on a local block list; http, IP addresses (also written as one number), look-alike names (`xn--`, letters from another alphabet), a user name before `@`, link shorteners, unusual ports and very long links are warnings; the text is first cleaned as a browser cleans it (tabs removed, a backslash read as `/`). In a sheet: links in cells, `HYPERLINK` targets and links attached to cells (SG-04, SG-05, TC-38). In RAN Guard 1.3.0: links in every part of an Office file and in Internet shortcuts, and a remote template or object that the file loads by itself when it opens is blocked (MITRE ATT&CK T1221); Check a link window in the Start menu (TC-39). Accepted: the real target behind a shortener cannot be known without opening it, and the block list is kept by hand | SR-18 · TC-30, TC-38, TC-39 | M/H **High** |
| T-51 | DF-15 reports | Reports reveal what a person opens: file names often hold names, customers or projects (personal data under the Bahrain PDPL) | A report carries only the SHA-256, real type, extension, verdict and reason codes; the file name stays on the computer, in its own log; clean files are never reported (done, TC-31) | SR-09, SR-17 · TC-31 | M/M **Med** |
| T-46 | Lab ports | A service that must stay inside (the database, the API, the dashboard, Docker's unencrypted remote API) becomes reachable, or a program opens a port nobody noticed; or something readable crosses the network | Only Nginx is published, on 127.0.0.1 (done). `tools/exposure_check.py` runs Nmap on every TCP port of 127.0.0.1 and fails on a closed project port, an open forbidden port or a port nobody has explained (done 22 Oct: PASS; a test listener on 9999 and Discord on 6463 were both reported as new). Wireshark: on 8443 only TLS 1.3, the word `password` in none of 5,976 captured packets; on 8080 only a redirect (one cookie in clear, F-18, fixed) (done 22 Oct) | SR-08, SR-19 · TC-34, TC-35 | M/H **High** |

### 6.5 Denial of service

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-23 | DF-1 login | Login flood: each Argon2id check uses 64 MiB of memory, so parallel requests can exhaust memory and CPU | Rate limit on login and password change in the app, and a second, independent limit in Nginx (10 per minute, burst 5); the client address is set by Nginx so it cannot be spoofed (done, tested live). Memory and process limits on every container (API 1 GB, 200 processes), so a flood slows the API but cannot starve the laptop (done, 5 Oct) | SR-03 · TC-13 | M/M **Med** |
| T-24 | DF-1 login | Attacker locks a real user out by failing logins on purpose | Lock is temporary, 15 min; per-client rate limit slows the attacker; admin unlock and password reset (done); repeated lockouts reported as a finding (SB-03, done). See F-07 | SR-03 · TC-24 | M/L **Low** |
| T-25 | DF-4 | Slow or stuck database hangs requests | 5 s connection timeout; 30 s statement timeout for `ran_app` (done, tested) | NFR-01 | L/M **Low** |
| T-26 | DF-6 | Oversized upload exhausts memory or disk | Size checked from the request header before the body is read (HTTP 413, logged); per-file and row limits; all-or-nothing load (done, tested); Nginx refuses bodies over 101 MB before they reach the API (done, tested live) | SR-10 · TC-10 | M/M **Med** |
| T-43 | DF-13 | A crafted sheet keeps the checker busy or fills its memory: a zip bomb, a workbook that claims 16,384 columns, thousands of rows at one spot (every pair of rows compared and reported), or millions of formula cells | Before parsing: 20 MB (from the request header, then the body), 200 MB unpacked, .xlsx or .csv whose content matches its name, no macro part. While reading: the workbook's own size claim ignored, at most 50,000 rows and 1,000,000 cells. While checking: each row reported once per distance rule, at most 1,000,000 distances per rule and 200,000 problems, then 422. Worst case measured: refused in about 8 s using 3 MB (before the fix: 184 s and 510 MB for 2,000 rows). See F-14 (done, tests) | SR-10 · TC-10 | M/M **Med** |
| T-49 | RAN Guard scanner | A crafted file stops the scanner or the computer: a small ZIP that unpacks to gigabytes ("zip bomb"), thousands of parts, a part whose size claim is false; or one refused report blocks every later report in the outbox (F-16) | Unpacking limited to 50 MB per part, 200 MB in all and 5,000 parts, counted while reading (the size claim is not trusted); a package that cannot be fully checked is blocked; one scan at a time in the watcher; a report refused for good (400, 422) is dropped and counted, the others wait and are sent later (done, `tests/test_guard_content.py`, `tests/test_guard_outbox.py`) | SR-17 · TC-30, TC-32 | M/M **Med** |
| T-52 | Database and anchor volume | The lab's data is lost (a broken disk, a mistake, ransomware) and the backup turns out to be unusable: never restored, saved without the anchor file, readable only with keys that were not kept, or no new laptop can be installed to restore it on (F-22); or a backup with password hashes reaches Git (F-23) | Backup with its SHA-256 and the anchor file, saved first; kept offline and encrypted with a copy of the `secrets` folder; `backups/` and `*.dump` ignored by Git, and the drill refuses to run otherwise; every month the drill restores the backup into a scratch database, compares every table with the lab, reads the copy with the lab's keys (chain, seals, encrypted fields) and builds a new database from zero (done 25 Oct, TC-40) | SR-07, SR-14 · TC-40 | L/H **Med** |

### 6.6 Elevation of privilege

| ID | Element | Threat | Controls | Refs | Risk |
|---|---|---|---|---|---|
| T-27 | API | A lower role calls a higher-role endpoint (API5:2023) or reads another record by changing its ID (BOLA, API1:2023) | Role read from the database on every request; central deny-by-default RBAC dependency; test that fails if any route lacks a permission; automated role × endpoint matrix (done, 21 tests). Object-level checks with the data endpoints (W4) | SR-04 · TC-04 to TC-06 | M/H **High** |
| T-28 | Admin role | Admin changes roles, including their own, or hides the evidence | Role changes logged as high-risk; admin cannot change own role or disable self (done, tested). No role can alter audit data: no endpoint exists, the audit schema is append-only and the chain shows any change (done) | SR-05 · TC-15 | L/H **Med** |
| T-29 | All containers | Break-out from a container to the host, or a foothold that survives a restart | Non-root users (uid 10001, 10002); data mounted read-only (done). Every container: read-only file system with small in-memory folders only where needed, **all Linux capabilities dropped** (the database and Nginx get back only the 5 and 4 their start-up needs), `no-new-privileges`, memory and process limits, rotated logs; checked on the running lab by `python -m tools.security_scan` (done, 5 Oct; TC-28) | SR-16 · TC-28 | L/H **Med** |
| T-31 | Rule catalogue | A crafted catalogue file runs code when it is loaded (unsafe YAML deserialisation, CWE-502) | Loaded only with `yaml.safe_load`, which cannot create Python objects (done, `test_catalogue_cannot_run_code`) | SR-10 | L/H **Med** |
| T-44 | DF-14 files | A file opened on a staff computer runs code as the user: VBA or Excel 4.0 macros, a DDE link that starts another program (MITRE ATT&CK T1559.002), an ActiveX control or an embedded object, a program disguised as a document, or known malware (T1204.002: user opens a malicious file) | RAN Guard before opening: real type from the first bytes (a disguised program blocked); any VBA macro blocked and a damaged Office file blocked (oletools); content rules (YARA) block Excel 4.0 macro sheets and DDE links and warn about ActiveX controls, embedded objects and links to other workbooks; Windows Defender for known malware (report only); the file hashed again just before it opens; on the right-click, a double-click and every finished download; blocked files reported to the framework (done; EM-12 met: 8 of 8 risky files stopped, 0 of 3 clean files blocked; TC-30, TC-32) | SR-17 · TC-30, TC-32 | H/H **High** |

---

## 7. Findings from reviewing the current build (28 September 2026)

Modelling the running prototype, not only the design, found the following issues. Each has an owner step and is re-checked when fixed. F-09 was found later, during manual testing of the correction workflow on 29 September; F-10 and F-11 by the first automated security scan and F-12 by the injection test, both on 5 October; F-13 during the hands-on walkthrough of the workflow on 11 October; F-14 by a stress test of the sheet check on 13 October, before it was offered through the API; F-15 to F-17 while building and testing RAN Guard on 20 October; F-18 with Wireshark on 22 October (phase 1 of `cyber_tools_plan.md`); F-19 to F-21 between 22 and 25 October (see each row); F-22 and F-23 while the backup and restore drill was prepared on 25 October.

| ID | Severity | Finding | Evidence | Fix | Target |
|---|---|---|---|---|---|
| F-01 | **High** | The API container receives the database **superuser** password. If the API were compromised, the attacker would control the whole database, including (later) the audit tables and triggers. This defeats least privilege and separation of duties. | The `api` service loads the whole `.env` (`env_file`), which includes `POSTGRES_PASSWORD`; `backend/app/db.py` builds an admin connection URL; the official PostgreSQL image makes `POSTGRES_USER` a superuser. | Separate one-shot `migrate` service with administrator credentials; the API receives only the application password and JWT key. | **Fixed 28 Sep** (`test_hardening.py`, `db_checks` 13/13) |
| F-02 | Medium | Validation errors (HTTP 422) echo the submitted values, **including the password**, and reveal validation rules such as the username pattern. | `POST /auth/login` with an invalid username and a 130-character password returned both values under `"input"` plus the regex. | Custom validation-error handler that returns only field names and generic messages; rejected requests logged without values. | **Fixed 28 Sep** (`test_hardening.py`) |
| F-03 | Low | Responses carry `server: uvicorn`, which helps an attacker fingerprint the stack. | Response headers seen in `/docs` on 27 Sep. | Start Uvicorn with `--no-server-header`; security headers at Nginx (W5). | **Fixed 28 Sep** |
| F-04 | Medium | Security events exist only in the container log: they are lost on `docker compose down` and can be edited by anyone with host access. | `docker compose logs api` is the only record. | Every security log line is also written to `audit.audit_event`: append-only (privileges and trigger), HMAC hash chain with its own key, anchors in the database and in a file on a separate volume; `POST /audit/verify-chain`. | **Fixed 1 Oct** (9 tests; live check on PostgreSQL) |
| F-05 | Medium | No rate limiting yet: password spraying and Argon2 memory exhaustion are possible. | No limiter on `/auth/login`. | SlowAPI rate limit on login and password change, HTTP 429 and a `rate_limited` log entry (app); Nginx limits (W5). | **Fixed 28 Sep** (app layer) |
| F-06 | Medium | Secrets are environment variables, visible to `docker inspect` and to every process in the container. | `env_file: .env` in `docker-compose.yml`. | Docker secrets mounted as files under `/run/secrets`, one set per service; settings read them from files; `python -m app.make_secrets` creates them from `.env` (values never printed) and can then remove them from `.env`; `db_checks` confirms no secret is an environment variable. | **Fixed 4 Oct** (11 tests; `docker compose config` and a live run with files only) |
| F-07 | Low | Anyone who knows a username can lock that account on purpose. Accepted trade-off of lockout. | Lockout test. | Keep the lock short; admin unlock and per-client rate limit (done 28 Sep); repeated lockouts and failed sign-in bursts reported by the behaviour analysis (SB-01, SB-03). | **Fixed 5 Oct** (accepted residual: a short lock) |
| F-08 | Low | The revoked-token list is never cleaned up and grows over time. | `app.revoked_tokens` has no clean-up. | The scheduled job deletes, every hour, the entries whose token has already expired; migration `0011` gives `ran_app` DELETE on that table only together with a trigger that refuses to remove the entry of a token that is still valid (T-35). | **Fixed 4 Oct** (tests; `db_checks` 39/39; live check: 3 expired entries removed, the valid one kept) |
| F-09 | Medium | A temporary password (admin reset, admin-created account, or `--generate` on the command line) could stay the user's password for ever. The admin who saw it could later sign in as that user, for example approve a correction as an engineer, defeating the four-eyes rule (SoD-1) and making the logs attribute the action to the wrong person. OWASP ASVS 4.0.3 V2.3.1 requires that initial secrets never become long-term passwords. | Manual test, 29 Sep: after an admin reset of `eng1`, the temporary password was accepted as `eng1`'s normal password and nothing asked for a change. | Migration `0006`: `must_change_password` and `temp_password_expires_at`. Until the user changes it, every endpoint protected by `require()` answers 403 "Password change required" (logged); the old password cannot be reused; after 24 h the temporary password no longer signs in. Accounts created before the fix keep their chosen passwords; an admin reset applies the rule to them. | **Fixed 30 Sep** (4 tests; live check on PostgreSQL) |
| F-10 | Medium | The `cryptography` library (46.0.7) had four published advisories: certificate-chain checks, PKCS#7 decryption and the OpenSSL copy inside its wheels. The project uses it for AES-256-GCM, HKDF and the lab certificate, not for chain checks or PKCS#7, so the exposure was low, but a known-vulnerable crypto library must not ship. | `pip-audit` on `requirements.txt` (PYSEC-2026-3552, -3553, -3554, GHSA-537c-gmf6-5ccf). | Upgraded to `cryptography` 50.0.2; encryption, certificate and secret tests pass; the scan now runs on every requirement file and on the packages inside the running containers. | **Fixed 5 Oct** (`python -m tools.security_scan`) |
| F-11 | Low | The jobs heartbeat file was in the shared `/tmp` folder (predictable name in a folder everyone can write, CWE-377). | Bandit B108 on `backend/app/config.py`. | Moved to `/run/ran/jobs_heartbeat`, a folder created for `appuser` only (mode 700); the health check reads the new path. | **Fixed 5 Oct** (`test_jobs.py`) |
| F-12 | Low | A record number or page offset larger than PostgreSQL's 64-bit integers (for example 40 nines) reached the database, which refused it with an error the API did not catch: the answer was a generic 500 instead of 422. No data was exposed, but a crafted request could fill the log with errors. | The injection test (`tests/test_injection.py`); confirmed on PostgreSQL (`bigint out of range`). | Every ID and offset now has an upper bound (`backend/app/params.py`): such values are refused as invalid input before any SQL runs. | **Fixed 5 Oct** |
| F-13 | Medium | A line of the audit-chain anchor file (`/anchors/chain_anchors.jsonl`) was 198 zero bytes. The anchor had been written but not forced to disk, and the laptop or Docker stopped (5 Oct) before the data reached it. From then on every chain check failed, so **no new anchor was stored for six days** (the check anchors only an intact chain) and cutting off the newest events would not have been noticed. The hourly ERROR and the SB-09 finding were recorded, but no person was alerted, and the report "`truncated` at event -1" did not say what was wrong. The 5,291 events and the 18 anchors in the database were intact. | `POST /audit/verify-chain` during the walkthrough (step B14), 11 Oct; the line found by reading the file; file last changed 5 Oct 12:39 UTC; `docker compose logs jobs` shows `audit_chain_broken` every hour. | Incident handling: a copy of the file kept as evidence, only the damaged line removed, chain valid again (5,301 events, 37 anchors, new anchor). Code: every anchor is forced to disk (`fsync`); an unreadable line is reported as `anchor_file_damaged` with its line number (API, log, SB-09 finding, dashboard), also when the bytes are not text (before: a server error). Alerting a person is a recommendation for production (send ERROR events to the company's monitoring). | **Fixed 11 Oct** (3 tests in `test_audit.py`, 1 in `test_behaviour.py`; live check; retested after a laptop restart on 12 Oct) |
| F-14 | Medium | The sheet check compared every row with every nearby row and kept every pair it found. A sheet of 2,000 rows all at one position took **184 s and 510 MB** to check; 5,000 such rows would take much longer, and a few uploads at once could exceed the API's 1 GB memory limit and stop it for everyone. A workbook can also claim to be 16,384 columns wide, and the reader then padded every row to that width. Harmless as a command on the laptop, a denial of service once anyone with `datasets:upload` can send any file to `POST /sheets/check`. | Stress test with crafted sheets on 13 Oct, before the endpoint was released (`clean_rows` with every site at one spot; a forged `<dimension ref="A1:XFD1048576"/>`). | Each row is reported once per distance rule (with the closest row); rows are compared only with rows of the same name or address in the cells around them; at most 1,000,000 distances per rule and 200,000 problems per sheet, then 422 with a clear message; the workbook's size claim is ignored; at most 50,000 rows and 1,000,000 cells (413). The same 2,000-row sheet is now refused in about 8 s with 3 MB; the department's 993-row sheet is checked in 0.5 s with the same result as before (459 Review). | **Fixed 13 Oct** (2 tests in `test_check_site_sheet.py`, 1 in `test_sheets_api.py`) |
| F-15 | Low | RAN Guard gave Windows Defender a relative path; Defender answered "file not found" with exit code 2, which also means "threat found", so a clean document was blocked. | Manual test of a clean .docx on the laptop. | Defender always gets the full path; the verdict is read from Defender's own words ("found no threats", "found 1 threats"); a failed scan is a warning "could not be scanned", never clean. | **Fixed 20 Oct** (EM-12 run: 0 of 3 clean files blocked) |
| F-16 | Medium | A report the framework refused for good (HTTP 422, for example a reason code the API did not know yet) stayed at the head of RAN Guard's outbox and was sent first every time, so no later report from that computer would ever have reached the dashboard. | Code review before the content-rule codes were released. | Reports refused with 400 or 422 are dropped and counted in the log; the API accepts every code RAN Guard can send, and a test keeps the two lists (and the dashboard's names) in step. | **Fixed 20 Oct** (`tests/test_guard_outbox.py`; live: `report sent=1 waiting=0 dropped=0`) |
| F-17 | Low | After RAN Guard was merged, the automated security scan failed on `main`: three low Bandit findings had no review and five review notes did not follow the required format. | `tests/test_security_scan.py` on 20 Oct. | Each finding reviewed and marked on its line with the reason above it. | **Fixed 20 Oct** (security scan PASS, Bandit 11,252 lines) |
| F-18 | Low | The dashboard's `_streamlit_xsrf` cookie had no `Secure` flag, so the browser also sent it in clear text with a request to `http://127.0.0.1:8080`: a cookie belongs to the host, not to the port. It is Streamlit's protection against cross-site requests, not the sign-in token, which is never kept in a cookie. | Wireshark capture of a request to port 8080 (step 1.5), 22 Oct. | Nginx gives every cookie from the API and the dashboard `Secure` and `SameSite=Strict` (`proxy_cookie_flags`), set once for the whole HTTPS server; test. Retest through Nginx: `Set-Cookie: _streamlit_xsrf=…; Path=/; SameSite=Strict; Secure`. Browsers still send a Secure cookie to `http://127.0.0.1`, because they treat the loopback address as trustworthy, so the lab cannot show the last step; for a real host name they do not. | **Fixed 22 Oct** |
| F-19 | Low | Password guessing with a user name that does not exist raised no security finding. SB-01 counts failed sign-ins per existing account, because its finding is about a person, so sign-ins with an unknown name are left out; SB-02 needs five different accounts. The six wrong sign-ins of the lab scenario were in the audit chain (`login_failed reason=unknown_user`), but no detector reported them. | Lab scenario of phase 3 (TC-36), 22 Oct: Suricata's rule 9100003 raised its alert for the same sign-ins. | The network view covers it: the alert is imported into the audit chain and raised as SB-11 (25 Oct). A detector for many unknown names from one client would need the client's address in the audit event, which it does not hold today (recommendation). | **Covered 25 Oct** (SB-11) |
| F-20 | Medium | The dashboard image carried Pillow 12.3.0, Streamlit's image library, with 37 published advisories, all fixed in 13.0.0. Pillow came in as a dependency of Streamlit and was not pinned; Streamlit 1.65.0 did not accept Pillow 13. The dashboard does not take images from users, so the exposure was low, but a known-vulnerable library must not ship. | `pip-audit` in the evaluation run of 25 Oct (EM-08 went from Yes to No), on the dashboard's requirement file and inside the running dashboard container. | Streamlit 1.66.1 (the first version that accepts Pillow 13) and Pillow 13.0.0 pinned in `frontend/dashboard/requirements.txt`; dashboard tests pass. The same run's gitleaks result (two possible secrets) was an invented 16-digit import key in a test, not a credential: allowlisted with its reason. | **Fixed 25 Oct** (`python -m tools.security_scan`) |
| F-21 | Low | Updating RAN Guard from 1.2.0 to 1.3.0 stopped with "DeleteFile failed; code 5. Access is denied" on `RAN Guard.exe`: the Downloads watcher of the old version was still running, and `CloseApplications=force` did not stop it. A user who chose *Skip this file* would have kept the old program with the new files, so the protection would silently stay out of date (T-50). | Installing 1.3.0 on the laptop, 25 Oct. | The installer stops every RAN Guard of the user before it copies anything (`taskkill` in `PrepareToInstall`) and starts the watcher again at the end; RAN Guard 1.3.1; a test checks the installer script. | **Fixed 25 Oct** (1.3.1 installed over 1.3.0 with the watcher running) |
| F-22 | Medium | A first installation on an empty database stopped at migration `0010` with "column sites.access_info does not exist": the migration encrypted every field of today's list, and the site fields only come with migration `0014`. The lab worked because its database was built step by step from 1 October; a new laptop, or a restore onto one (runbook section 7), would not have started (T-52). | A first installation from an empty database while the restore drill was prepared (PostgreSQL 16, 25 Oct). | Migration `0010` names the fields of its own revision (serial numbers only); `convert_existing` takes the list; the restore drill builds an empty database from zero every month; a test checks the migration. | **Fixed 25 Oct** (on the laptop: the migrations ran to the end on an empty database, 29 tables and the same schema version as the lab) |
| F-23 | Low | The `backups` folder of the runbook was not ignored by Git: `git add .` would have committed a database backup with the password hashes and the encrypted values; the runbook only asked to check `git status` (T-52). | Review of the backup procedure, 25 Oct. | `backups/` and `*.dump` in `.gitignore`; the restore drill refuses to write a backup if Git would not ignore it; a test checks both lines. | **Fixed 25 Oct** (`git status` after the drill showed no backup file) |

---

## 8. Risk rating and risk register

**Rating matrix** (likelihood × impact, before controls):

| Likelihood ↓ / Impact → | Low | Medium | High |
|---|---|---|---|
| **High** | Med | High | High |
| **Medium** | Low | Med | High |
| **Low** | Low | Low | Med |

**Risk register** (from the proposal, updated with status; R-S11 to R-S14 were added by this threat model):

| ID | Risk | L | I | Rating | Status on 28 Sep | Residual |
|---|---|---|---|---|---|---|
| R-S1 | HMAC or audit key compromised, allowing undetectable forgery | M | H | High | Mostly done: seal and audit keys are Docker secrets given only to the API, must differ from each other and from the token key (checked at start-up), key ID stored for rotation. Hardware-backed storage recommended for production | Med |
| R-S2 | Insider with database superuser access rewrites records and the audit chain | L | H | Med | Mostly done: separate DB roles; record seals detect direct changes and are checked every hour; evidence tables refuse changes unless the trigger is first disabled; chain anchors on a separate volume, refreshed every hour. Anchors on a separate system recommended for production | Low |
| R-S3 | Broken object- or function-level authorisation | M | H | High | **Done**: central RBAC, route-coverage and role matrix tests (new endpoints included automatically), object-level check on corrections (404), property-level masking on sites | Low |
| R-S4 | JWT misconfiguration (weak secret, long expiry, unexpected algorithm) | M | H | High | **Done**: fixed algorithm, secret length check, 15 min, revocation; 6 tests | Low |
| R-S5 | Data leakage via Git, reports, screenshots or a shared dashboard | M | H | High | Partial: synthetic data, `.gitignore`, screenshot review; dashboard reads only through the API as the user, shares nothing between sessions and has downloads off (5 Oct); exports always masked, permission-bound and logged, bulk exports reported by SB-10 (5 Oct); gitleaks over the whole history found no secret (5 Oct) | Low |
| R-S6 | Synthetic data unintentionally mirrors real sites | L | M | Low | Done: invented names and IDs, random coordinates; supervisor sample review pending | Low |
| R-S7 | Malicious upload (oversized, malformed, formula payloads) | M | M | Med | **Done**: loader and upload checks; formula text neutralised in every export and on the dashboard (5 Oct) | Low |
| R-S8 | Brute-force or credential-stuffing attack on login | M | M | Med | **Done**: lockout, rate limiting, generic errors; Nginx layer W5 | Low |
| R-S9 | Container or database misconfiguration (exposed port, default password, root) | M | H | High | Partial: no DB port and no API port (only Nginx, on 127.0.0.1); database on an internal network with no internet; non-root API; Docker secrets; admin password kept out of the API (F-01 fixed); read-only containers without capabilities, with memory and process limits (5 Oct) | Low |
| R-S10 | Anomaly or behaviour findings treated as evidence of misconduct | M | M | Med | Mostly done 4–5 Oct: rule-based, explainable findings worded as leads; triage as confirmed or false positive with a required note, logged; false positives stop counting towards risk; user risk visible only to Admins and Auditors, triaged only by an Auditor and never about themselves; evaluation: 0 of 121 normal data changes and no normal user activity in a simulated month flagged. Thresholds to be tuned with the mentor | Low |
| **R-S11** | API compromise gives full database control through the superuser password (F-01) | M | H | High | **Fixed 28 Sep**: separate `migrate` service | Low |
| **R-S12** | Security events lost or edited before the audit chain exists (F-04) | M | M | Med | **Fixed 1 Oct**: hash-chained, anchored audit log | Low |
| **R-S13** | Someone who saw a temporary password acts as that user, bypassing the four-eyes rule (F-09) | M | H | High | **Fixed 30 Sep**: change required before any other action; 24 h expiry | Low |
| **R-S14** | The data encryption key is lost, so encrypted serial numbers can no longer be read | L | H | Med | Mitigated 4 Oct: offline backup of the `secrets` folder (not on cloud sync); `make_secrets` never replaces the key with a different one; key ID stored for a later rotation | Low |
| **R-S15** | A malicious file is opened on a staff computer before anything checks it | H | H | High | **Done 19 and 20 Oct**: RAN Guard on the right-click, a double-click and every finished download; macros, disguised programs, DDE links, Excel 4.0 macro sheets and network-share links blocked; Defender for known malware (EM-12 met). Depends on the user turning RAN Guard on in Default apps | Med |
| **R-S16** | RAN Guard reports are forged, lost or reveal personal data | M | M | Med | **Done 20 Oct**: device tokens with their own audience and scope, revocable; pinned certificate; outbox; refused reports cannot block it (F-16); no file names | Low |
| **R-S18** | A link in the data or in a file leads a user to a fake sign-in page, runs a script or program, or leaks the Windows sign-in hash (T-45) | M | H | High | **Done 25 Oct**: every link judged on its text, never opened; dangerous schemes and network shares blocked, suspicious links warned, in sheets, in Office files, in Internet shortcuts and in the Check a link window. A shortener's real target and new phishing names remain unknown | Med |
| **R-S17** | An attack on the network is never noticed because the application does not log it (T-47, F-19) | M | M | Med | **Done 22 and 25 Oct**: Suricata on the captures and live inside Nginx's network; every scripted scenario raised its alert (EM-14 met); alerts in the audit chain and on the Security page (SB-11). The sensor runs only when started | Low |
| **R-S19** | The lab's data cannot be recovered after a loss, because the backup was never restored, or needs keys or an installation that no longer work (T-52, F-22) | L | H | Med | **Done 25 Oct**: backup and restore drill (`tools.restore_drill`) every month, its first run PASS on the laptop; the backup is readable only with the same keys, so the `secrets` folder is kept with it (R-S14) | Low |

---

## 9. Control mapping (requirement → implementation → evidence)

| SR | Requirement (short) | Implementation today | Evidence | Status |
|---|---|---|---|---|
| SR-01 | Argon2id passwords, no plaintext | `backend/app/security.py` (`hash_password`, `password_problems`); temporary passwords must be changed at first sign-in and expire after 24 h (F-09, migration `0006`) | `test_password_is_stored_as_argon2id_hash`, `test_weak_passwords_are_rejected`, `test_temporary_password_only_lets_the_user_change_it`, `test_expired_temporary_password_no_longer_signs_in` | Done |
| SR-02 | Short-lived, fixed-algorithm tokens; logout revokes | `backend/app/security.py`, `backend/app/auth.py`, migrations `0002` and `0003` (sessions end on password change) | 6 token tests incl. `test_alg_none_token_is_rejected`, `test_logout_revokes_the_token`; `test_change_password_ends_every_session` | Done |
| SR-03 | Lockout and rate limiting | Lockout in `backend/app/auth.py`; SlowAPI limit in `backend/app/ratelimit.py` | `test_account_locks_after_five_failed_attempts`, `test_login_is_rate_limited_per_client` | Done (Nginx layer W5) |
| SR-04 | Deny-by-default server-side authorisation | `get_current_user`; `backend/app/permissions.py` matrix; `require()` dependency on every protected route | `test_every_route_is_public_session_or_protected`, `test_every_role_against_every_protected_route`, `test_code_matrix_matches_design_document`, `test_analyst_sees_only_own_requests` | Done |
| SR-05 | Separation of duties; admin actions audited | SoD-1 (API + DB constraint `ck_correction_four_eyes`), SoD-4 and SoD-6 (API + DB constraint `ck_finding_not_own`); SoD-3: the `audit` schema is append-only for `ran_app` and a trigger refuses changes even for the superuser; admin actions logged as warnings in the hash-chained audit log | `test_nobody_approves_their_own_correction`, `test_database_itself_refuses_self_approval`, `test_admin_cannot_change_own_role_or_disable_self`, `test_role_change_applies_at_once_and_is_logged`, `tests/test_audit.py`, `tests/test_behaviour.py`; `db_checks` 47/47 | Done |
| SR-06 | HMAC-SHA256 record integrity, key outside DB | `backend/app/sealing.py`, `backend/app/integrity.py`; seals written by publication; `POST /integrity/verify`; hourly scheduled check (`backend/app/jobs.py`); check on read in `GET /sites` and equipment; migration `0008` | `tests/test_integrity.py`, `tests/test_jobs.py`; `db_checks` | Done |
| SR-07 | Append-only, hash-chained audit log, UTC | `backend/app/audit.py`: every `ran_security` event chained with HMAC-SHA256 in `audit.audit_event`; anchors in `audit.chain_anchor` and on the `anchors` volume, refreshed every hour by `backend/app/jobs.py`; append-only `audit` schema with a trigger; migration `0009` | `tests/test_audit.py`, `tests/test_jobs.py`; `db_checks` | Done (external anchor storage for production) |
| SR-08 | TLS; database not reachable from outside | Nginx: TLS 1.2/1.3 only, HTTP redirects; only Nginx is published (127.0.0.1); database on an internal network | `tests/test_proxy.py`; live check with `openssl s_client` (TLS 1.0/1.1 refused) | Done (company CA certificate in production) |
| SR-09 | Encryption at rest; masking by role | `backend/app/masking.py` (coordinates to 2 decimals, serials to last 4), used by corrections, sites and equipment; `backend/app/field_crypto.py`: AES-256-GCM encryption of serial numbers, site access notes and landlord details (DC-20) in raw uploads, corrections and `core`, key from a Docker secret; CHECK constraints refuse clear text; migration `0010` encrypted the rows already stored | `tests/test_encryption.py` (12 tests), `test_published_coordinates_are_masked_by_role`, `test_sensitive_fields_are_engineer_only_and_masked`; `db_checks` 36/36 (no clear-text serial stored); live check on PostgreSQL | Done (coordinates masked only, DC-14) |
| SR-10 | Input validation; upload limits | Pydantic schemas with unknown fields refused; shared file checks in `backend/app/loader.py`; size limit before reading in `backend/app/datasets.py`; bounds on every ID and offset (`backend/app/params.py`) | 5 loader tests, 9 upload tests, filter validation tests, `tests/test_injection.py` (1,260 payload requests) | Done |
| SR-11 | Parameterised queries only | SQLAlchemy Core throughout | Code review; Bandit over all application code (8,030 lines, 5 Oct): no finding left, 20 reviewed and marked with the reason (`test_our_code_has_no_unreviewed_bandit_finding`); injection test of every read endpoint (`tests/test_injection.py`), also live on PostgreSQL | Done |
| SR-12 | CSV-injection-safe exports | Formula text stored as plain text; `backend/app/exports.py` (`safe_cell`) adds a leading apostrophe in every export; the dashboard uses the same rule on screen and has its own downloads off | `test_formula_text_is_stored_as_plain_text`, `test_formula_text_from_an_upload_is_neutralised_in_the_export`, `test_formula_text_gets_an_apostrophe_and_the_dashboard_uses_the_same_rule` | Done |
| SR-13 | Security headers, CORS, generic errors | Generic errors (also from Nginx: JSON 413 and 429); input never echoed; no server header or version; docs off by default; security headers and CSP in `infra/nginx/snippets` (the dashboard has its own policy, `dashboard_headers.conf`); no CORS headers, so browsers block other sites from calling the API | `test_db_down_returns_generic_error`, `test_invalid_input_is_not_echoed_back`, `test_every_answer_carries_the_security_headers`, `test_the_dashboard_policy_allows_no_inline_or_foreign_script` | Done |
| SR-14 | No secrets in code or Git; secret scanning | `.gitignore`, `.dockerignore`, `SecretStr`, key length and separation checks; Docker secrets under `/run/secrets` (`backend/app/make_secrets.py`); gitleaks over the whole Git history, offline and redacted, with an allowlist of invented test values only (`.gitleaks.toml`) | `test_no_secret_is_passed_as_an_environment_variable`, `test_each_service_gets_only_its_own_secrets`, `tests/test_secrets.py`, `test_the_secret_allowlist_names_only_invented_values_that_exist`; `db_checks`; full-history runs on the laptop, 5 Oct: 58 and later 65 commits, no secret | Done |
| SR-15 | No unresolved high-severity dependency issues | Pinned versions, also of a library that only comes in as a dependency when it needs a fix (Pillow); `pip-audit` on every requirement file and on the running containers (`tools/security_scan.py`) | First scan found F-10 (fixed); the evaluation run of 25 Oct found F-20 (fixed); `test_every_requirement_is_pinned_to_one_version` | Done |
| SR-16 | Non-root containers; least-privilege DB roles; no default credentials | `appuser` (uid 10001), `dashuser` (uid 10002); `ran_app` grants; statement timeout; admin password only in `migrate`; every container read-only, capabilities dropped, `no-new-privileges`, limited | `python -m app.db_checks`: 47/47; `test_hardening.py`; the hardening check of `tools/security_scan.py` | Done |
| SR-17 | Files are scanned before they are opened; blocked files are refused and reported | RAN Guard on the staff computers (`backend/guard`: `identify.py`, `macros.py`, `content.py` with `rules/workbook.yar`, `antivirus.py`, `scan.py`, `window.py`, `watch.py`); reports through `backend/app/guard_reports.py` into the audit chain; Blocked files page on the dashboard. The upload points keep their own type, macro and size checks (DC-27) | `tests/test_guard_content.py`, `tests/test_guard_watch.py`, `tests/test_guard_outbox.py`, `tests/test_guard_reports.py`; `python -m tools.measure_guard` (EM-12, TC-30); live end-to-end test on the laptop (TC-32) | Done on the staff computers; ClamAV at the upload points deferred |
| SR-18 | Links are checked without being opened; dangerous ones refused | `backend/quality/links.py` (with `link_blocklist.txt`); sheet rules SG-04 and SG-05 in `quality/sheets.py`; RAN Guard: `RAN_Network_Share_Link`, `guard/officelinks.py` and the Links step of `guard/scan.py`, the Check a link window (`guard/window.py`) | `tests/test_links.py` (the network is refused during every check), `tests/test_guard_links.py`, `test_each_rule_finds_its_sample_and_nothing_else`; laptop runs on 25 Oct (TC-38, TC-39) | **Done 25 Oct** |
| SR-19 | The network exposure matches the design and is re-checked after changes; network alerts reach the dashboard | `tools/exposure_check.py` (Nmap on every TCP port of 127.0.0.1, compared with the design and with the laptop's explained ports in `data/exposure_baseline.json`); Wireshark captures of a sign-in on 8443 and a request to 8080; every cookie Secure and SameSite=Strict at Nginx (F-18). Network alerts: Suricata through `tools/ids_scan.py` (offline and `--live`) with `infra/suricata/ran-lab.rules`; `tools/lab_scenarios.py`; `backend/app/ids_import.py` into the audit chain; detector SB-11 and the Security page's Source column | `tests/test_exposure_check.py` (8 tests), `test_cookies_from_the_services_travel_over_https_only`; `tests/test_ids_scan.py`, `tests/test_ids_import.py`; laptop runs on 22 Oct (exposure PASS; TC-36: every scenario's alert) and 25 Oct (TC-37: imported, chain intact); captures and Suricata results in `data/` (outside Git) | **Done 25 Oct** |

**Summary:** 19 done, 0 partial, 0 planned.

---

## 10. Security architecture (target)

**Defence in depth.** Each critical property is enforced at more than one layer:

1. **Network:** only Nginx is published, on 127.0.0.1, with TLS 1.2/1.3, security headers and its own rate limit; the API and database are not published; the database network has no internet (done).
2. **Identity:** Argon2id, strong password policy, short-lived tokens, lockout, revocation.
3. **Authorisation:** one central deny-by-default dependency, object- and property-level checks, four-eyes approval (W4).
4. **Data:** database constraints and least-privilege grants; HMAC seals on trusted records; AES-256-GCM encryption of sensitive fields, done in the API so the database never holds the key (done).
5. **Evidence:** append-only, hash-chained audit log with anchors on a separate volume, refreshed every hour by the scheduled jobs (done).
6. **Detection:** rule-based anomaly detection on every upload with per-site risk (done); behaviour analysis of the audit log every hour with per-user risk and Auditor triage (done); both shown by role on the dashboard, which reads only through the API (done); an Isolation Forest beside the behaviour rules was measured on the simulated month as a second opinion below the rules' thresholds, not as a control (phase 5, `docs/evaluation.md`, done 25 Oct).
7. **Pipeline:** Bandit, pip-audit, gitleaks and the container check in one command, `python -m tools.security_scan` (done 5 Oct); OWASP ZAP API scan with `--zap` (done 5 Oct: 0 high or medium alerts).
8. **Staff computers:** RAN Guard scans every file before it opens (real type, macros, content rules, Windows Defender) and every finished download, and reports what it blocks to the audit chain (done 20 Oct); it also checks every link inside an Office file or an Internet shortcut without opening it, and offers a Check a link window (RAN Guard 1.3.0, done 25 Oct).
9. **Network:** the exposure check compares every open port with the design (done 22 Oct); Suricata watches the traffic after TLS, and its alerts join the audit chain and the Security page next to the application's own findings, a small SIEM view (done 25 Oct).

**Key separation.** Each secret has one purpose and only the components that need it can read it.

| Secret | Purpose | Readable by | Status |
|---|---|---|---|
| `JWT_SECRET` | Sign access tokens | API only (not the `jobs` container) | Done (Docker secret) |
| `APP_DB_PASSWORD` | API and jobs → database as `ran_app` | API, `migrate` and `jobs` | Done (Docker secret) |
| `POSTGRES_PASSWORD` (superuser) | Migrations only | Database and `migrate` service only; **not the API** | Done (F-01 fixed; Docker secret) |
| `RECORD_HMAC_KEY` | Record integrity seals | API and the `jobs` container (hourly check); never the database or `migrate`; must differ from `JWT_SECRET` | Done (Docker secret) |
| `AUDIT_CHAIN_KEY` | Audit hash chain | API and the `jobs` container (chain check and its own events); must differ from the other keys | Done (Docker secret) |
| `DATA_ENCRYPTION_KEY` | Encrypt sensitive fields at rest (AES-256-GCM, key derived with HKDF) | API, the `jobs` container (the integrity check reads decrypted content) and the `migrate` job (which encrypted the rows stored before encryption existed); **never the database**; must differ from the other three keys; key ID stored in every value | Done (Docker secret) |
| Pseudonymisation key | Keyed tokens for identifiers | API | Not built: masking by role and AES-256-GCM field encryption cover the need (DC-14); optional for production |

## 11. Residual risk

An adversary with full control of the host and access to the keys could defeat any software-only control. The design reduces this by key separation, keeping keys outside the database, least-privilege database roles and external anchoring of the audit chain. Hardware-backed key storage (HSM or cloud KMS) is recommended for any production adoption.

## 12. References

- Shostack, A. (2014). *Threat modeling: Designing for security*. Wiley.
- OWASP. *Threat Modeling Cheat Sheet*; *API Security Top 10 (2023)*; *Application Security Verification Standard 5.0*.
- NIST SP 800-63B-4, *Digital Identity Guidelines: Authentication and Authenticator Management*.
- NIST SP 800-92, *Guide to Computer Security Log Management*.
- RFC 8725, *JSON Web Token Best Current Practices*; RFC 9106, *Argon2*.
- NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*; RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
- PostgreSQL documentation, *pgcrypto*, section "Security Limitations".
- Kingdom of Bahrain, Law No. (30) of 2018 with Respect to Personal Data Protection (relevant to the planned landlord fields).
- MITRE ATT&CK: T1204.002 *User Execution: Malicious File*; T1559.002 *Inter-Process Communication: Dynamic Data Exchange*; T1187 *Forced Authentication*; T1547.001 *Registry Run Keys / Startup Folder*.
- Microsoft Security Advisory ADV170021, *Microsoft Office Defense in Depth Update* (DDE).
- VirusTotal, *YARA documentation*; oletools (Decalage), *olevba*.

---

*AI assistance: this draft was prepared with Claude from the approved proposal and the current code. The author reviewed it against the running prototype.*

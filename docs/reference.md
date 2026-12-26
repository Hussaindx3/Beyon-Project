# RAN Data Security Framework: full reference

Every feature, command and endpoint of the lab, for the people who run it. The short overview is the
project's [`README.md`](../README.md).

A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection.
Senior Project (CLP), Bahrain Polytechnic, with Batelco (Beyon).

> **Data policy:** this project uses **synthetic data only**. Never add real Batelco
> records, IP addresses, credentials or site locations to this repository.

**Using the system** (every page by role, RAN Guard, Check a link): [`docs/user_manual.md`](user_manual.md).

## Project structure

```
backend/      the back end: everything in the API image (api, jobs and migrate services)
frontend/     the front end: the dashboard (its own image)
infra/        the HTTPS proxy (Nginx settings)
extension/    RAN Guard for the browser (Chrome and Edge)
tools/        developer tools, not in any image
tests/        automated tests
docs/         documents and diagrams
```

| Path | Purpose |
|------|---------|
| `backend/app/` | FastAPI application: API, security (sign-in, roles, encryption, seals, audit chain), scheduled jobs |
| `backend/quality/` | Validation rules and engine, publication gate, anomaly detectors, baseline profiler |
| `backend/data_generator/` | Synthetic RAN data generator with answer keys |
| `backend/migrations/`, `backend/alembic.ini` | Database schema changes (Alembic) |
| `backend/Dockerfile`, `backend/requirements.txt` | Builds the API image (Python 3.12, non-root user) and its pinned packages |
| `frontend/dashboard/` | Streamlit dashboard (role-based pages that read the API with the user's token), with its own `Dockerfile` |
| `infra/nginx/` | The HTTPS proxy: the only way into the lab |
| `extension/` | RAN Guard for the browser: the Chrome and Edge extension that checks every site before it opens |
| `tools/` | Security scan, evaluation report, site-sheet import and check, database diagrams |
| `tests/` | Automated tests (pytest) |
| `docs/` | Design, threat model, data dictionary, evaluation report, security test report, diagrams, back-end walkthrough and work log |
| `docker-compose.yml` | Starts PostgreSQL, the API, the jobs, the dashboard and Nginx together |
| `pyproject.toml` | Tells Python where the code lives, so every command runs from the project folder |
| `requirements-dev.txt` | Packages for the laptop: the back end's, plus tests and security scanning |
| `.env.example` | Template for local settings; copy it to `.env` |

## Run the lab (Windows PowerShell)

```powershell
# 0. Once per laptop: a Python environment with the project's packages. The last line lets
#    "python -m app...", "python -m quality..." and "python -m tools..." run from this folder.
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pip install -e .
# 1. Create your local settings file (only once) and fill in every CHANGE_ME value.
#    Generate each password and key with:  python -c "import secrets; print(secrets.token_urlsafe(48))"
copy .env.example .env
# 2. Turn the passwords and keys into Docker secret files (folder "secrets", ignored by Git)
.venv\Scripts\python -m app.make_secrets
#    and create the lab's HTTPS certificate (also in "secrets")
.venv\Scripts\python -m app.make_cert
# 3. Start everything
docker compose up --build
# 4. Once it works, remove the passwords and keys from .env so only one copy remains
.venv\Scripts\python -m app.make_secrets --remove-from-env
```

The lab is reached **only through Nginx over HTTPS** (`https://127.0.0.1:8443`; `http://127.0.0.1:8080`
just redirects). The certificate is self-signed, so the browser warns the first time: choose
*Advanced* and *Proceed*. Nginx allows only TLS 1.2 and 1.3, adds security headers to every
answer, limits login attempts and upload size a second time, and the API itself is not
published at all.

Passwords and keys are **Docker secrets**: each container reads only its own files under
`/run/secrets`, and none of them appears as an environment variable or in `docker inspect`
(threat model F-06). Ordinary settings (database name, user names, switches) stay in `.env`.

Then open:
- https://127.0.0.1:8443/health  → `{"status":"ok"}`
- https://127.0.0.1:8443/health/db  → `{"database":"ok"}`
- https://127.0.0.1:8443/docs  → interactive API documentation
- https://127.0.0.1:8443/dashboard/  → the dashboard (sign in with your lab account)
- https://lab.ranguard.tech/dashboard/ (or https://ranguard.tech/dashboard/) → the same dashboard from the web,
  behind Cloudflare Access (docs/handover/web_access.md). Since 9 November 2026 it is served day and night by the
  lab's Azure server, not by this laptop (DEPLOYMENT.md, DC-56). Only the dashboard: the API and `/docs` answer
  there with 404 (DC-48)

Stop with `Ctrl + C`, or `docker compose down` from another terminal.

**After a `git pull` that changed anything in `infra/nginx/`**, restart the proxy so it reads the new
settings (Nginx reads them only when it starts, and `--build` does not restart it):

```powershell
docker compose up -d --force-recreate proxy
```

## Set up the database (tables, roles, data)

Tables and the limited application account are created **automatically**: when the lab
starts, the one-off `migrate` service runs `alembic upgrade head` and exits, and only then
does the API start. It is the only service that holds the database administrator password.

```powershell
# Run migrations again (for example after pulling new code)
docker compose run --rm migrate
# Load the synthetic CSV files from ./data into the staging area
docker compose exec api python -m app.loader --data /data
# Check that the API has only the permissions it needs (47 checks)
docker compose exec api python -m app.db_checks
```

`docker compose exec api alembic ...` is refused on purpose: the API container does not
have the administrator password.

The database has three areas: `staging` (raw uploads, insert-only), `core` (clean data with
strict constraints) and `app` (user accounts). The API connects as `ran_app`, which cannot
delete, drop or create tables, create roles or read password hashes. The administrator
account is used only by the `migrate` service.

## User accounts and login

```powershell
# Create a user (roles: Admin, "RAN Engineer", "Data Analyst", Auditor, Intern).
# --generate creates a strong random password and shows it once. It is temporary:
# the user must change it at first sign-in, within 24 hours.
docker compose exec api python -m app.users create --username eng1 --role "RAN Engineer" --generate
```

Then open https://127.0.0.1:8443/docs → `POST /auth/login` → copy the `access_token` →
click **Authorize** and paste it → try `GET /auth/me` and `POST /auth/logout`.

Security behaviour: Argon2id password hashes; passwords of 15+ characters (NIST SP 800-63B-4);
one generic error for every failed login; account locked for 15 minutes after 5 failures;
tokens expire after one hour, use a fixed algorithm (HS256) and are revoked on logout; the
role is always read from the database. Security events are written to the API log:
`docker compose logs api | findstr ran_security`

## Roles and permissions

Five roles (Admin, RAN Engineer, Data Analyst, Auditor, Intern) and 29 permissions are
defined in `backend/app/permissions.py`, the single source of truth for the RBAC table in
`docs/design_spec.md`. Every endpoint is protected by one dependency, `require("<permission>")`;
anything not listed is denied (HTTP 403) and the denial is logged. `GET /auth/me` shows
your role and permissions.

```powershell
# Create the first Admin from the command line (only needed once)
docker compose exec api python -m app.users create --username admin1 --role Admin --generate
```

After that, the Admin manages accounts through the API (`/admin/users`: list, create,
disable, enable, unlock, reset password, change role). A reset gives a random temporary
password shown once; the user then chooses their own with `POST /auth/change-password`.
Changing or resetting a password ends every older session of that user.

Temporary passwords (a reset, an account created by an Admin, or `--generate`) must be
changed before anything else: the login answer says `"password_change_required": true`,
and every other endpoint answers 403 "Password change required" until the user calls
`POST /auth/change-password`. A temporary password that is not changed within 24 hours
(`TEMP_PASSWORD_HOURS`) no longer signs in; the Admin must reset it again (finding F-09). An Admin can never change their own role or disable
their own account (separation of duties), and every admin action is logged.

**Deleting an account (DC-63)** takes three people: an Admin asks (`POST /admin/users/{id}/delete-request`, never
for their own account), the account is disabled at once, and two RAN Engineers approve on *Account deletions*
(never the Admin who asked nor the account itself, never from an account made in the last 7 days). The second
approval deletes it for good; one refusal ends the request. The account's row stays, so the audit chain keeps its
meaning. Its name may later be given to a new account, which has its own ID (DC-66); the reuse is a
high-risk event that names the deleted account's ID.

**Forgot your password? (DC-68)** The sign-in page has *Forgot your password?*: the person types their username and
the Admins are told (`POST /auth/forgot-password`, no sign-in). The answer is the same for every name, so it tells
nobody which accounts exist; the request changes nothing on the account (no lock, no new password), one request
waits per account, a disabled account gets none, and the requests are limited per address (5 an hour in the API,
the sign-in's limit in Nginx). The Admin sees the requests on *Accounts and devices* and on *Home*, checks it is
really the person, and gives a temporary password in person with `python -m app.users reset` on the lab server
(or `POST /admin/users/{id}/reset-password`), which closes the request; or dismisses it
(`POST /admin/password-resets/{id}/dismiss`), never for their own account. The lab sends no e-mail and a password
is never on a screen. Requests and their ends are insert-only tables (migration 0018) and every step is in the
audit chain.

## Generate synthetic data

The generator uses only the Python standard library, so it runs without installing anything:

```powershell
python -m data_generator.generate --sites 1000 --seed 42
```

It writes CSV files to `data/` (ignored by Git): `sites`, `sectors`, `cells`, `equipment`,
`controllers`, `transmission`, plus `ground_truth.csv`, the answer key listing every injected
error and the validation rule that should catch it. Error rates are set in
`backend/data_generator/reference.py`. Use `--clean` for a dataset without errors, and `--sites 10000`
for performance tests.

Since 5 October each site also has **access information and landlord details** (the most common
gap named by the mentor). They are invented (`Landlord 0412`, phone numbers `+973 0NNN NNNN`,
a format no real number has), encrypted in the database like serial numbers, shown in full only
to engineers, and checked by VR-11 to VR-13; VR-14 checks that a 5G cell has a 4G anchor.
**Regenerate your data after pulling this change**: files made before it do not have the new
columns, so the upload refuses them.

### Demo dataset (to learn the tools)

A small dataset in which every result can be checked by eye: 80 sites with **exactly one error of
each type** (E1 to E14), and a "next month" export with **one anomaly and one normal change of each
kind**. Its IDs start after 7000 (`BH-CAP-7001`, `EQ-700001`, `TX-70001`) and it has its own random
stream, so it never shares an ID or a serial number with the main dataset in the same lab.

```powershell
.venv\Scripts\python -m data_generator.generate --demo --out data/demo
.venv\Scripts\python -m data_generator.drift --base data/demo --out data/demo/next --one-of-each
```

Expected results (kept true by `tests/test_demo_dataset.py`): 15 issues for the 14 errors (the
duplicate also declares sectors it does not have); after two approved corrections (exclude the
duplicate, fix the sector count) the corrected run has 12 issues and publication holds back 3
sites with everything attached to them; the next export gives 6 findings (AN-01 to AN-04, AN-06,
AN-07: 3 High, 2 Medium, 1 Low) and none of the 5 normal changes. A missing site (AN-05) is left
out of the demo: it only applies to a full export.

### Import another team's site sheet (data unification)

Each department keeps its own copy of the site list in its own layout. `tools.import_site_list` maps
one such sheet (one row per site: 3G/4G/5G site IDs, name, province, coordinates, coverage, cabinet,
power, sharing, media, structure, ownership) onto the six tables of the data dictionary and writes:

* `1_as_delivered/`: the sheet as it is, converted (what the rules say about it unchanged)
* `2_with_test_errors/`: the same with one known error of each type and its answer key
* `3_next_month/`: next month's export from the Northern region with one anomaly and one normal
  change of each kind
* `id_map.csv` (the sheet's own IDs) and `import_report.txt` (every mapping and count, and questions
  for the data owner about fields the rules do not cover yet)

```powershell
.venv\Scripts\pip install -r backend/requirements.txt # openpyxl and defusedxml, to read .xlsx safely
.venv\Scripts\python -m tools.import_site_list "C:\path\to\site_sheet.xlsx" --out data/dummy --as-of 2026-10-14
```

Sites become `BH-<REGION>-5001` and up (sheet ID + 5000), so they never share an ID with the main or
the demo dataset. Status, dates, sectors, cells, equipment and links are not in such a sheet and are
invented with a fixed seed; landlords are numbered placeholders (PDPL). The workbook is untrusted
input: only `.xlsx` or `.csv`, at most 20 MB, parsed only with defusedxml, values only (formulas are
never evaluated), control characters removed, and unknown provinces, coverage or media left empty so
the rules report them instead of the import guessing. Keep the sheet and the output out of Git
(`data/` and `*.xlsx` are ignored).

### Check a department's sheet as it is

`tools.check_site_sheet` checks such a sheet without converting it: nothing is invented, so every
problem it reports is the sheet's own, with the row number Excel shows. The rules
(`backend/quality/sheet_rules.yaml`, SH-01 to SH-15) name the sheet's own columns: mandatory fields, unique
IDs, ID format, 3G/4G/5G IDs of one site, coordinates inside Bahrain, a site recorded twice, a site
far from its town, values from the agreed lists, tower height, and fields that contradict each
other. `Review` marks two fields that disagree where the data owner must say which one is right. A
rule whose columns are missing is skipped; three generic checks run on any sheet: formula text
(CSV/formula injection), hidden spaces or characters, and repeated rows.

```powershell
.venv\Scripts\python -m tools.check_site_sheet "C:\path\to\site_sheet.xlsx"
```

The summary is printed and an Excel report (Summary and Issues) is written to `data/sheet_check/`.
Formulas in the sheet are read as text and never evaluated; the report never contains a live formula.

The same check runs without the command line, for any `.xlsx` or `.csv` file with any name
(at most 20 MB), signed in as an Engineer or Analyst:

* **Swagger:** `POST /sheets/check` in https://127.0.0.1:8443/docs → *Try it out* → choose the
  file → *Execute*. The answer gives the counts by severity, every rule with its count, the rules
  skipped because their columns are missing, and the first 1,000 problems with their Excel row.
* **Dashboard:** page *Check a sheet* → choose the department → choose the file → *Check the sheet*:
  the same answer as metrics, a chart of problems per rule and tables with a severity filter. The
  department (one of Beyon's ten sections, `department=<code>` in Swagger) files the check's counts and
  score under it: `GET /sheets/checks` and the *Department files* part of *Data quality* list each
  department's sheet with its own score (DC-55). The file, its name and its values are never kept.

Every check also analyses the sheet as it is (`backend/quality/analysis.py`), in the answer's
`analysis` part and on the dashboard's tabs:

| Tab | What it shows |
|---|---|
| Quality score | One score out of 100: completeness 35%, validity (rows with no High or Medium problem) 35%, uniqueness 15%, plausibility (numbers in their usual range) 15%. Good is 90 or more, Fair 75 or more; a sheet with a High problem is Fair at best |
| Columns | For every column: what it holds (numbers, dates, text), how full, how many different values, lowest, median, highest |
| Distributions | For one column: number ranges, a count per month for dates, or the most frequent values |
| Repeats and outliers | Rows that repeat an earlier row, values repeated in an ID column, and numbers far from the rest (Tukey's far-out fences, 3 × IQR) |

The file is checked in memory and never stored or loaded; the log records who checked a sheet and
the counts only. A file that is not really .xlsx or .csv, a workbook with macros (415), a file over
20 MB or a "zip bomb" (413), and a sheet made to keep the server busy (422) are refused.

## Measure baseline data quality

```powershell
python -m quality.profile --data data
```

Prints completeness and issue counts and saves them to `data/baseline.json` and
`data/baseline.md`. These "before" numbers are compared with the "after cleaning" numbers
at the end of the project.

## Validate the data (rules VR-01 to VR-14)

The rules live in `backend/quality/rule_catalogue.yaml` (versioned configuration, not code):
severity, thresholds and allowed values can be reviewed and changed there, and a
rule can be switched off with `enabled: false`. The engine refuses to run if the
catalogue is invalid, and records its SHA-256 fingerprint with every report.

```powershell
.venv\Scripts\python -m quality.validate --data data
```

This writes `data/validation_report.md` (summary per rule) and `data/validation_report.json`
(every issue with its severity, message and suggested action). Because the synthetic
data comes with an answer key, the report also shows each rule's recall and false alarms.
On the seed-42 dataset every one of the 461 injected errors is found, with no false alarms.

## Upload and validate through the API

In `/docs` (signed in as a RAN Engineer or Data Analyst):

1. `POST /datasets/upload`: choose the six CSV files from `data/` (sites, sectors, cells,
   equipment, controllers, transmission), under any `.csv` names: each is recognised by its
   first row. Every file is checked before anything is stored; the answer shows the new `batch_id`.
2. `POST /validation/runs` with `{"batch_id": <id>}`: runs every enabled rule and stores the issues.
   `POST /validation/quick-check` with `{"batch_id": <id>}` answers in seconds, storing nothing,
   how many records publishing would hold back now (only the blocking rules, with the approved corrections).
3. `GET /validation/issues?run_id=<id>`: read the issues, filtered by `rule_id`, `severity`
   or `table` (Engineers, Analysts and Auditors). `GET /validation/issues/<issue_id>` gives one issue in full: its
   rule, the record as uploaded beside the trusted data now (masked for your role), the other
   issues on that record and its corrections. `GET /validation/runs/<run_id>/quality` scores the run out of 100
   by quality dimension, with clean records by table, issues by region and the score of the runs
   before it (counts only).

Uploads larger than 100 MB are refused before they are read (HTTP 413).

## Correct the data (four-eyes rule)

Raw uploaded data is never changed. A correction is a request that a **different**
engineer must approve:

1. `POST /corrections` (Engineer or Analyst): `update` a field, `exclude` a record (for
   example the second copy of a duplicate site) or `rename` a site (its sectors, equipment
   and links follow). A source reference and a justification are required.
2. `POST /corrections/{id}/approve` or `/reject` (Engineer, never on their own request).
3. `POST /validation/runs` with `{"batch_id": <id>, "apply_corrections": true}` checks the
   data with the approved corrections applied, giving the "after" figures.

The database itself refuses a self-approved correction, and a proposal cannot be edited
once submitted. Data Analysts see only their own requests; precise coordinates and serial
numbers are masked for every role except RAN Engineer.

## Publish to the trusted tables (core)

After reviewing a corrected run, a RAN Engineer publishes it:

1. `POST /publications` with `{"run_id": <id of the corrected run>}`.
2. Records with a blocking issue (rules marked `blocks_publication: true` in the catalogue:
   VR-01 to VR-04 and VR-06 to VR-08), duplicate IDs or values that `core` would refuse are
   **held back**, together with every record that depends on them. Warnings (VR-05, VR-09 to
   VR-14) do not stop a record.
3. The answer shows how many records were published and held back per table, the reasons,
   and the before/after figures (completeness, duplicate sites, issues: EM-01 to EM-03).
4. `GET /publications/{id}/held-back?reason=VR-02` lists what was held back and why;
   `GET /sites` shows the published sites (coordinates masked unless you are a RAN Engineer).

Publication is refused (HTTP 409) if the rules or the approved corrections changed since
the run, or if the run was already published, so what was reviewed is exactly what is
published. It is all or nothing: if the database refuses one record, nothing is published.

## Integrity seals (detect changes made outside the system)

Every published record is sealed with HMAC-SHA256 using `RECORD_HMAC_KEY`, a key that only
the API holds (add it to `.env`, see `.env.example`; it must differ from `JWT_SECRET`).

- `POST /integrity/verify` (Admin or Auditor) checks every trusted record against its seal.
- `GET /integrity/alerts` lists records that were changed (`mismatch`), added (`unsealed`) or
  deleted (`missing`) outside publication. Alerts never show the data values.
- `GET /sites` shows `"integrity": "verified"` or `"mismatch"` for each record it returns.

Seals, checks and alerts are kept in the `audit` schema, where nothing can be changed or
deleted: the API account may only add rows, and a trigger refuses changes even for the
database superuser.

## Encryption of serial numbers (encryption at rest)

Serial numbers are stored **encrypted** (AES-256-GCM) in every table that holds them: raw uploads,
correction requests and the trusted records. The API encrypts before writing and decrypts after
reading, with `DATA_ENCRYPTION_KEY`, a Docker secret the database never receives. The database
itself refuses a serial number in clear text, and a ciphertext that was copied to another record or
swapped cannot be decrypted, so the change is detected and logged.

- `GET /sites/{site_id}/equipment`: the equipment of a published site. RAN Engineers see the full
  serial number, Admins, Analysts and Auditors the last 4 characters, Interns nothing.
- To see what the database really stores (ciphertext only):
  `docker compose exec db psql -U ran_admin -d randb -c "SELECT equipment_id, serial_number FROM core.equipment LIMIT 3"`

**Keep a backup of the `secrets` folder offline** (USB drive, not cloud sync): without
`data_encryption_key` the encrypted serial numbers can never be read again.

**Upgrading a lab created before this step** (its `.env` no longer holds the secrets):

```powershell
python -m app.make_secrets --add-key data_encryption_key   # new random key, never shown
docker compose up --build -d                                 # migration 0010 encrypts the stored serial numbers
docker compose logs migrate                                  # shows how many values were encrypted
```

## Audit log (tamper-evident)

Every security event (logins, refusals, corrections, publications, integrity alerts, ...)
is stored in `audit.audit_event`, each chained to the one before it with HMAC-SHA256 using
`AUDIT_CHAIN_KEY` (add it to `.env`; it must differ from the other keys).

- `GET /audit/events` (Admin, Auditor): every event, newest first.
- `GET /security/events` (Admin, Auditor): warnings only (failed logins, refusals, alerts).
- `POST /audit/verify-chain` (Admin, Auditor): checks every event. An edited, deleted or
  re-ordered event, or events cut off the end, are reported with the exact event ID. When
  the chain is intact, its head is anchored in the database and in a file on the separate
  `anchors` volume.

## Anomaly detection and risk scores

Validation rules find values that are wrong. Anomaly detection finds changes that look valid but
are suspicious when an upload is compared with the trusted data: a mast that moved, a site brought
back from decommissioning, one serial number on two units, an old file loaded again, sites that
vanished, a tenfold capacity jump, sectors pointing the same way, or a mass change. The detectors
and their thresholds are in `backend/quality/anomaly_catalogue.yaml` (AN-01 to AN-08).

```powershell
# 1. Make "next month's export" with anomalies and normal changes, and score the detectors offline
python -m data_generator.drift              # writes data/next/ and its answer key
python -m quality.anomaly_eval              # precision, recall, F1 -> data/next/anomaly_report.md
# 2. Load it into the lab (after data/ was published) and check it through the API
docker compose exec api python -m app.loader --data /data/next
```

In `/docs` (Engineer or Analyst): `POST /anomalies/runs` with `{"batch_id": <new batch>}`, then
`GET /anomalies?run_id=<id>` for the findings and `GET /risk/scores?run_id=<id>` for the sites
ranked by risk (High from 70). A finding is a lead, not proof: `POST /anomalies/{id}/triage` marks
it `confirmed` or `false_positive` with a note, and false positives stop counting towards risk.
Auditors can read everything but not triage.

## Scheduled jobs (checks that run by themselves)

The `jobs` container runs these every hour, as `system:jobs`, without anyone starting them:

- **integrity check** of every trusted record (a change made directly in the database is reported
  in `GET /integrity/alerts` and `GET /security/events`);
- **behaviour analysis** of the audit log (failed sign-in bursts, password spraying, repeated
  lockouts, permission probing, separation-of-duties attempts, mutual approvals, night-time
  actions, findings dismissed in bulk, integrity alarms);
- **audit chain check and anchor** (a broken chain is logged as an ERROR and never anchored);
- **clean-up of expired token revocations** (finding F-08). The database refuses to remove the
  revocation of a token that is still valid, so a logged-out token can never come back.

```powershell
docker compose ps                 # jobs should be "Up (healthy)"
docker compose logs jobs          # job_finished lines for each run
```

For a demo, set `INTEGRITY_CHECK_MINUTES=1` in `.env` and run `docker compose up -d jobs`.
The container has no port, is not on the proxy network, and holds neither the token key nor the
administrator password.

## Security behaviour findings and user risk

`POST /security/analyse` (Admin or Auditor; the jobs container also runs it every hour) reads the
whole audit log and stores new findings (rules in `backend/app/behaviour_rules.yaml`, SB-01 to SB-11;
SB-11 is a network alert from Suricata, see below).
`GET /security/findings` lists them and `GET /security/risk` ranks users by risk (Admin and
Auditor only). Only an **Auditor** may triage a finding (`POST /security/findings/{id}/triage`,
note required), and never one about themselves.

All services restart by themselves after a reboot (`restart: unless-stopped`); start Docker
Desktop and wait about a minute.

## Dashboard

`https://127.0.0.1:8443/dashboard/` shows the pages your role may see:

| Page | Roles | Shows |
|---|---|---|
| Home | All | The first page after sign-in: the state of the lab in figures (published sites; for Engineers, Analysts and Auditors the latest publication, the newest upload, the month's files or a sheet of new sites (DC-62), and its next step, the latest run's issues by severity and the latest anomaly run; for Admins and Auditors open security findings, the latest integrity check and RAN Guard files blocked today and in 7 days) and *Your tasks*, each a link to the page that does it (corrections waiting for your approval, never your own; an Analyst's own pending and rejected corrections; findings waiting for an Auditor's review, never about themselves) |
| Data quality | All | Published sites by region and status; for Engineers, Analysts and Auditors also the latest publication (before/after cleaning), the quality of a check (a score out of 100 with its grade and one part per quality dimension, the score over time, issues by region, clean records by table), validation runs, and *Department files*: each department's checked sheet with its own score (DC-55) |
| Monthly data | Engineer, Analyst, Auditor (reads only) | The month's six steps for an upload (upload, check, anomalies, correct, check again, publish): its issues (select one to see it in full: its rule, the record as uploaded beside the trusted data, what else is wrong with it), corrections decided by another engineer, the publication; a *Quick check* (what publishing would hold back now, nothing stored) and a *Deep check* (every rule, anomalies and the score); *Add files* takes any file: six CSV files under any names are uploaded as the month (each table recognised by its columns), one Excel or CSV file is checked and kept nowhere, other kinds are refused |
| Site profile | All | One published site: its record (masked for your role), sectors, cells, links and equipment with their seals, and its history (issues in every upload, corrections, anomaly findings) for Engineers, Analysts and Auditors |
| Site map | All | The published sites on a street map (OpenStreetMap), filtered by region and status, each point coloured by its status and labelled with its name, status and seal; choose a point to open its *Site profile*; *Find a site* by part of its ID or name moves the map to it and rings it; every point also listed in a table. Positions as the API gives them to your role: exact for Engineers, about 1 km for every other role. The browser fetches the street tiles from `tile.openstreetmap.org`, the one outside address the dashboard's policy allows, and names only the site's address to it (DC-70) |
| Anomalies and site risk | Engineer, Analyst, Auditor | Findings of an anomaly run by detector, the sites with the highest risk, the findings table; Engineers can triage |
| Security | Admin, Auditor | User risk, behaviour findings, integrity checks, recent warnings; only the Auditor can triage; chain verification; a *Live* switch that shows new warnings as they arrive (read again every 15 seconds) |
| Audit log | Admin, Auditor | Every event of a period (24 hours to 90 days) filtered by severity, type, user and words; events per day and by type; the newest whole-chain check; one event's own seal and link to the one before (*Intact* or *Broken*); a *Live* switch that shows the newest events as they arrive |
| Accounts and devices | Admin | Accounts by role and state (change a role, disable, enable, unlock; never one's own); the *Forgot your password?* requests, waiting first, with the reset command or Dismiss (DC-68); RAN Guard computers from the audit chain (revoke a token). No password is ever made or shown here: `python -m app.users create --temporary` / `reset` on the laptop; ask to delete an account (DC-63) |
| Account deletions | Admin, Auditor (every request), RAN Engineer (only those waiting for them, to approve or refuse) | The requests to delete an account: two RAN Engineers approve, never the Admin who asked nor the account itself; the second approval deletes it, one refusal ends the request (DC-63, DC-64) |
| Add sites | Engineer, Analyst (upload), Engineer or the Admin as manager (decide), Auditor (reads) | New sites from one .xlsx or .csv sheet with the site columns: checked at once by every rule; each row *To add* or *Kept out* with its reason in words (already in the official data, a probable duplicate of an official site, a blocking rule); another engineer approves (a sealed publication: *Sites* on Home rises) or refuses it with a note; the Admin may decide as the manager, never for an account made in the last 7 days (DC-61) |
| Check a sheet | Engineer, Analyst | Upload any .xlsx or .csv site sheet (20 MB): problems by severity and rule, with their Excel row, a quality score, every column profiled, distributions, repeats and far-out values; the file is not stored, only its counts and score under the department chosen first |
| Check a file | All | Upload any file (20 MB) before opening it: RAN Guard's checks on the server and the ClamAV antivirus (DC-53) (real type, scripts and installers, macros, content rules, what a ZIP holds, scripts and launch actions in a PDF or RTF, every link), the verdict BLOCKED, WARNING or CLEAN with the reasons first; the file is sent as `upload` plus its extension, checked in a separate limited process and deleted; logged as `file_checked` (DC-51) |

The company's logo, Batelco by Beyon, is at the top right of the sign-in page and of every page (DC-67); the
picture is served by the dashboard itself, so it asks nothing from outside the lab.

The dashboard is only a client of the API: it signs in through `POST /auth/login` and reads every
page with **your own token**, so it shows exactly what the API allows your role, masked the same way.
It has no password, key or database access of its own. The token stays on the server: the browser
holds only a random identifier from Nginx (an HttpOnly cookie no script can read), so **refreshing the
page keeps you signed in** for as long as the token is valid (one hour), each tab as its own account (DC-54),
and *Sign out* revokes the token and forgets that tab (DC-44). A temporary password must be changed there first. Streamlit's own table downloads are
switched off; the *Prepare … / Download …* buttons fetch files from the API's exports instead.

## Exports (CSV)

| Export | What it contains |
|---|---|
| `GET /exports/sites` (filters: `region`, `status`) | Published sites, coordinates to 2 decimals, integrity status |
| `GET /exports/equipment` (filter: `region`) | Published equipment, serial numbers as `****1234`, integrity status |
| `GET /exports/validation-issues?run_id=…` | The issues of one validation run |
| `GET /exports/anomalies?run_id=…` | The findings of one anomaly run with their triage decisions |

Engineers, Analysts and Auditors may export (`data:export`); Interns and Admins may not. A file
leaves the system's control, so it is **always masked, for every role** (an engineer reads precise
values through the API instead). Text that a spreadsheet would run as a formula starts with an
apostrophe, at most 50,000 rows go into one file, and every export is logged (who, which export,
how many rows; never the data). Five exports by one person within 30 minutes become a security
finding (SB-10).

## Security scan (one command)

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
docker compose up -d
.venv\Scripts\python -m tools.security_scan
```

| Check | What it looks for |
|---|---|
| Bandit | Security mistakes in our own Python code (`bandit.yaml`) |
| pip-audit, files | Known vulnerabilities in every pinned requirement file |
| pip-audit, running | Known vulnerabilities in the packages actually installed in the `api` and `dashboard` containers |
| hardening | Every container as Docker runs it: read-only, capabilities dropped, no-new-privileges, memory and process limits, ports only on 127.0.0.1 |
| gitleaks | Passwords, keys or tokens anywhere in the Git history (in Docker, offline, findings redacted; `.gitleaks.toml`) |

`--zap` adds an OWASP ZAP scan (about 10 minutes): it asks for a lab account, then attacks every
read endpoint that account may call, signed in and through Nginx; it never calls an endpoint that
changes data. The full report goes to `reports/zap_report.html` (ignored by Git).

The last line says `Overall: PASS` or `FAIL` with what to fix. A Bandit finding is either fixed or
reviewed: its line is marked `nosec` with the test id, and a comment just above says why. A secret
found in the history is never allowlisted: it is changed first, then removed from the history.
Only package names and versions leave the computer (pip-audit asks PyPI about them).

## Evaluation report

```powershell
docker compose up -d
.venv\Scripts\python -m tools.evaluate
```

Measures every evaluation metric of the proposal in one run (a few minutes) and starts the report
with each one against its target (EM-01 to EM-11): data quality before and after, the rules against
the answer key, anomaly and behaviour detection (precision, recall, F1), tampering with seals and the
audit chain, the whole workflow through the API (every sensitive action must be in the audit log;
response times, p95), performance, usability, the test suite with the role × endpoint matrix, and
the security scan. It ends with the measured answer to each research question (RQ1 to RQ5). The
report is written to `reports/evaluation.md`; `--quick` leaves out the tests and the scan.
`docs/evaluation.md` keeps the latest full run.

Usability (EM-11) is measured with RAN engineers: the session is planned in `docs/uat_plan.md` and
their ratings go into `docs/uat_results.csv` (participants as P1, P2, never by name). Before the session,
`python -m tools.make_uat_files "<the dummy sheet>"` writes the edited copy for task T2 and its answer key to
`data\uat\` (outside Git), and `docs/uat_pack.html` prints the task card, the feedback form and the
observation sheet.

## Run the tests

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pip install -e .
.venv\Scripts\python -m pytest
```

Every change goes through a branch and a pull request. Turn on the project's Git hook once, and a commit
on `main` is refused (`.githooks/pre-commit`):

```powershell
git config core.hooksPath .githooks
```

## Security measures already in place

- Passwords live only in `.env`, which Git ignores; `.env.example` holds placeholders.
- `backend/.dockerignore` keeps `.env` and data out of the Docker image.
- The database has no published port: it is reachable only inside the Docker network.
- Only Nginx is published, on `127.0.0.1` and over HTTPS (TLS 1.2/1.3); the API and the database are not published.
- The API container runs as a non-root user.
- Error responses are generic; details go to the server log only.
- Invalid input is rejected without echoing the submitted values or the validation rules.
- Each container gets only the secrets it needs: the API never sees the database
  administrator password, and the `migrate` service never sees the token signing key.
- The API does not announce its server software (no `server` header).
- Login is limited to 10 attempts per minute per client (HTTP 429), on top of the account lockout.
- All database access goes through SQLAlchemy (parameterised queries).
- Serial numbers are stored encrypted (AES-256-GCM) with a key the database never holds, and the
  database refuses them in clear text.
- Integrity and audit-chain checks run every hour by themselves (`jobs` container), and expired
  token revocations are cleaned up without ever allowing a valid one to be removed.
- The dashboard holds no secrets, reads only through the API with the user's token, shares no cache
  between users, renders no raw HTML and runs under its own strict content policy.
- Exports are always masked, neutralise spreadsheet formulas (CSV injection) and are logged.
- Every container is read-only, runs without Linux capabilities (the database and Nginx keep only
  the few their start-up needs), cannot gain new privileges, and has memory and process limits.

## Handover (D12)

[`docs/handover/`](handover/README.md) holds what the next owner needs: the operations runbook
(start, health checks, backups and the restore drill, what to do when a check fails), the data-governance recommendations
drawn from the findings, and the guide for running the prototype on real data inside Batelco (approvals
and the gaps to close first). The prototype itself only ever holds synthetic data.

The full threat model (data-flow diagram, STRIDE analysis, risk register, open
findings and requirement-to-test mapping) is in [`docs/threat_model.md`](threat_model.md).
The system design (database roles, API contract, RBAC matrix and test plan) is in
[`docs/design_spec.md`](design_spec.md), the architecture diagram in
[`docs/img/architecture.png`](img/architecture.png), and the results of every security test, scan
and finding in [`docs/security_test_report.md`](security_test_report.md).
The plan for the practical cyber-security tools recommended by the mentor (network exposure check, file
guard, intrusion detection, link check, machine learning) is in
[`docs/cyber_tools_plan.md`](cyber_tools_plan.md).

## RAN Guard: the file guard on the staff computers

RAN Guard (`backend/guard`) scans a file **before it opens** on a Windows computer: its real type, macros
(oletools), the project's own content rules (`backend/guard/rules/workbook.yar`, YARA), what a ZIP holds,
the scripts, launch actions, embedded files and links of a PDF or RTF (`guard/documents.py`, 1.5.0) and
Windows Defender. The same checks run on the server for the dashboard's *Check a file*
(`POST /files/scan`, DC-51), with ClamAV in a container of its own in place of Defender (`antivirus`,
`backend/app/antivirus.py`, DC-53).
It runs from the right-click menu, on a double-click (after the user turns it on in Settings > Apps >
Default apps) and on every finished download, and reports what it blocks to the framework's audit chain
(dashboard page *Blocked files*). Design: DC-26 to DC-28 in `docs/design_spec.md`; threats T-44, T-45 and
T-48 to T-51 in `docs/threat_model.md`; results in `docs/security_test_report.md`, section 7.10.

```powershell
packaging\build_installer.bat                       # builds RAN Guard.exe, then build\installer\RAN-Guard-Setup-<version>.exe
.venv\Scripts\python -m guard <file>                # scan one file from the command line
.venv\Scripts\python -m guard.report enrol https://127.0.0.1:8443 secrets\tls_cert   # an Admin enrols this computer
.venv\Scripts\python -m tools.enrol_device <computer-name>   # a tester's own computer: its token for a USB stick (DC-50)
.venv\Scripts\python -m tools.make_guard_samples     # harmless test files (workbooks, PDF, RTF, ZIP...) in data\samples\guard (outside Git)
.venv\Scripts\python -m guard.content <file>        # what the content rules find
.venv\Scripts\python -m tools.measure_guard --stop <risky files> --clean <clean files>   # EM-12
```

A file blocked only because it could not be fully checked (too large to unpack, damaged, locked) can be opened after typing OPEN; the Admin sees it on *Blocked files* as *Opened anyway by the user* (DC-52). Every other block is final.

RAN Guard 1.4.0 and later also report from testers' own computers through the web address, with Cloudflare's service token for RAN Guard and each computer's device token (DC-50; `docs/handover/web_access.md`, section 8).

Its log is `%LOCALAPPDATA%\RANGuard\guard.log` (every start, verdict and report; never a token). Only
harmless samples are used for testing; no real malware.

## Network: exposure check and intrusion detection (Suricata)

The exposure check runs Nmap on every TCP port of `127.0.0.1` and compares the result with the design (only
8443 and 8080 open). Suricata, a network intrusion detection system, runs in Docker with the ET Open rules
and the lab's own (`infra/suricata/ran-lab.rules`): on a saved capture with no network, or live inside
Nginx's network, after TLS, where the traffic to the API is readable. After a live run its alerts go into
the audit chain and appear on the dashboard's Security page as findings SB-11 (source *Network
(Suricata)*). Only the lab's own address is ever scanned or tested. Design: DC-29 in `docs/design_spec.md`;
threats T-46 and T-47; results in `docs/security_test_report.md`, sections 7.11 and 7.12.

```powershell
.venv\Scripts\python -m tools.exposure_check                  # open ports against the design (Nmap)
.venv\Scripts\python -m tools.ids_scan --update                # download the ET Open rules (once)
.venv\Scripts\python -m tools.ids_scan data\captures\<file>.pcapng   # Suricata on a saved capture
.venv\Scripts\python -m tools.ids_scan --live                  # the sensor, until Enter; then the alerts go to the dashboard
.venv\Scripts\python -m tools.lab_scenarios                    # in a second window: three scripted attacks on the lab
docker compose exec api python -m app.ids_import live          # import again by hand (adds nothing twice)
```

Captures and Suricata's results stay in `data/` (outside Git): they can hold what crossed the network.

## Links: checked without opening them

Every link is judged on its text alone and never opened (`backend/quality/links.py`): BLOCK for anything that runs
something or reaches a network share (`javascript:`, `file:`, `\\server\share`, `ms-msdt:`, every scheme other than
https, http and mailto) and for names on `backend/quality/link_blocklist.txt`; WARN for http, IP addresses, look-alike
names, `@` before the name, shorteners, unusual ports and very long links. The sheet check reports them as SG-04 and
SG-05; RAN Guard 1.3.0 checks the links inside Office files and Internet shortcuts, and has a *Check a link* window in
the Start menu. Design: DC-30; results: `docs/security_test_report.md`, section 7.13.

```powershell
.venv\Scripts\python -m quality.links "https://www.example.com" "javascript:alert(1)"   # verdicts, never opened
.venv\Scripts\python -m tools.make_link_samples           # test files in data\samples\links (outside Git)
.venv\Scripts\python -m guard data\samples\links\remote_template.docx   # RAN Guard on one of them
```

## RAN Guard for the browser (Chrome and Edge)

The extension in `extension/` checks the address of every site before it opens, with the same link rules (DC-49): a site on the block list is BLOCKED, one with a reason to doubt it (http, an IP address, a look-alike name, `@` before the name, a shortener, an unusual port) gets a WARNING page with *Go back* or *Continue*, anything else opens with nothing shown. The browser applies its rules before the page's request leaves the computer; the extension reads no page, keeps no history and sends no address anywhere. Install it on the lab laptop: `chrome://extensions` or `edge://extensions` > *Developer mode* > *Load unpacked* > the `extension` folder.

```powershell
.venv\Scripts\python -m tools.build_extension     # after changing link_blocklist.txt or links.py: rewrites extension\rules.js
```

Then press the extension's reload button in `chrome://extensions`.

## Machine learning beside the rules

`python -m tools.behaviour_ml` compares an Isolation Forest (scikit-learn) with the behaviour rules on the simulated
month of the evaluation; the result is section 4 of `docs/evaluation.md`. It is an evaluation, not a control: the
rules stay the control of record (DC-31).

## Access for invited devices (private tailnet)

Invited people can open the dashboard and the API from their own computers, and RAN Guard on their computers
can report to the lab, through Tailscale: `tailscale serve` (never Funnel) passes HTTPS on the laptop's tailnet
name, port 8443, to Nginx on `127.0.0.1:8443`, so Docker still publishes nothing beyond the laptop. Only
devices the laptop is shared with get in, and the tailnet policy gives them port 8443 only. Set-up, policy and
ending access: [`docs/handover/remote_access.md`](handover/remote_access.md).

```powershell
.venv\Scripts\python -m tools.remote_access_check          # tailnet only, Funnel off, Docker on 127.0.0.1, certificate trusted
.venv\Scripts\python -m tools.enrol_device <computer-name> # RAN Guard on an invited computer: its token, into data\devices\
```

## Backup and restore drill

```powershell
.venv\Scripts\python -m tools.restore_drill     # once a month, with the lab running (Command Prompt or PowerShell)
```

It saves the audit-chain anchor file and makes a backup of the database in `backups\` (ignored by Git), then
proves it can be used: restored into a scratch database, every table compared with the lab, the copy read
with the lab's keys (audit chain, seals, encrypted fields), the runbook's restore command run over it, and an
empty database built from zero as on a new laptop. The live database is only read. It ends with
`Restore drill: PASS`. Keep the backup offline and encrypted, with a copy of the `secrets` folder
(runbook, section 7; TC-40).

## Diagrams and the back end

* [`docs/img/system_flow.png`](img/system_flow.png): the whole system on one page: a sheet check,
  the monthly upload into the trusted data, next month's export, the checks that run by themselves and
  who sees what, with the security control of every step.
* [`docs/img/database_workflow.png`](img/database_workflow.png) and
  [`docs/img/database_core.png`](img/database_core.png): the database tables. Both are drawn from
  `backend/app/schema.py`, so they cannot drift from the real tables (a test fails if they do).
* [`docs/backend_walkthrough.md`](backend_walkthrough.md): read-only queries that follow one site
  from the raw upload to the trusted tables, its seal and its audit events, ending with a change the
  database refuses. For showing the back end live.

After a change to the tables, redraw the database diagrams and render them with the Mermaid command
line (`mmdc`):

```powershell
.venv\Scripts\python -m tools.schema_diagram     # rewrites docs/img/database_core.mmd and database_workflow.mmd
```

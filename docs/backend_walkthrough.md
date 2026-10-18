# Backend walkthrough: one site through the database

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Version** | 1.0, 14 October 2026 |
| **Purpose** | Show the back end (where and how the data is kept) live, by following one site from the raw upload to the trusted tables and the evidence it leaves |
| **Diagrams** | `img/system_flow.png` (the data journey), `img/database_workflow.png` (workflow and evidence tables), `img/database_core.png` (the trusted RAN data model). The two database diagrams are drawn from `backend/app/schema.py` (`python -m tools.schema_diagram`) |

Every query here only **reads**. The one write at the end is meant to be refused.

## 0. Before the session

The site followed below is `BH-NOR-5001` (Saar Test Site 001, the first site of the department's dummy
sheet). It is in the trusted tables only after the first-month folder of the import was uploaded,
validated with `apply_corrections: true` and published (README, "Import another team's site sheet").
Any published site works: section 1 lists some.

Open the database console (administrator account, inside the container; nothing is published outside).
The names are `POSTGRES_USER` and `POSTGRES_DB` of `.env` (the defaults of `.env.example` below); the
same line works in PowerShell and in the Command Prompt:

```
docker compose exec db psql -U ran_admin -d randb
```

Then, inside `psql`:

```
\pset pager off
\x auto
\set site 'BH-NOR-5001'
```

## 1. The four areas of the database

```sql
SELECT table_schema AS area, count(*) AS tables
FROM information_schema.tables
WHERE table_schema IN ('staging', 'core', 'app', 'audit')
GROUP BY 1 ORDER BY 1;

SELECT site_id, site_name, region FROM core.sites ORDER BY site_id LIMIT 5;
```

| Area | Holds | Protection |
|---|---|---|
| `staging` | Every upload exactly as received, all text | The application may only add rows: no change, no delete |
| `app` | Users, validation runs and issues, corrections, publications, anomaly runs, security findings | Four-eyes and roles enforced by the API and by database constraints |
| `core` | The trusted RAN data | Only the publication gate writes here; sensitive fields encrypted; every record sealed |
| `audit` | Hash-chained events, seals, integrity checks and alerts, chain anchors | Append-only: a trigger refuses any change or delete, even by the administrator |

## 2. Staging: the raw upload, never changed

```sql
SELECT batch_id, source, loaded_by, loaded_at, row_count
FROM staging.load_batch ORDER BY batch_id DESC LIMIT 3;

SELECT batch_id, site_id, site_name, latitude, longitude, left(landlord_phone, 20) AS landlord_phone_stored
FROM staging.sites WHERE site_id = :'site' ORDER BY batch_id DESC;

\dp staging.sites
```

*Say:* each upload is a batch; the same site appears once per upload. The landlord phone is already
stored encrypted (`enc:v1:...`). `\dp` shows the application account (`ran_app`) has only `SELECT` and
`INSERT` (`ar`): it can add but never change or delete raw data.

## 3. App: what the rules found and what people decided

```sql
SELECT run_id, batch_id, kind, issue_count, left(catalogue_sha256, 12) AS rules
FROM app.validation_run ORDER BY run_id DESC LIMIT 3;

SELECT rule_id, severity, table_name, record_id, message
FROM app.validation_issue
WHERE run_id = (SELECT max(run_id) FROM app.validation_run WHERE kind = 'raw')
ORDER BY severity, rule_id LIMIT 10;

SELECT request_id, table_name, record_id, action, proposed_by, decided_by, status
FROM app.correction_request ORDER BY request_id DESC LIMIT 5;

\d app.correction_request
```

*Say:* every run stores the fingerprint of the rule catalogue it used. Every correction keeps who
proposed and who decided. At the bottom of `\d`, the constraint `ck_correction_four_eyes`
(`decided_by <> proposed_by`) means the database itself refuses a self-approved correction, even if the
API had a bug.

## 4. Publication: what reached the trusted data and what was held back

```sql
SELECT publication_id, run_id, published_by, records_published, records_held_back
FROM app.publication ORDER BY publication_id DESC LIMIT 3;

SELECT table_name, record_id, reasons
FROM app.publication_holdback
WHERE publication_id = (SELECT max(publication_id) FROM app.publication) LIMIT 5;
```

*Say:* records with a blocking issue never reach `core`; each one is listed with the rule that stopped it.

## 5. Core: the trusted record

```sql
SELECT site_id, site_name, region, latitude, longitude, last_publication_id,
       left(access_info, 24) AS access_info, left(landlord_phone, 24) AS landlord_phone
FROM core.sites WHERE site_id = :'site';

SELECT equipment_id, equipment_type, left(serial_number, 30) AS serial_number_stored
FROM core.equipment WHERE site_id = :'site';

\d core.equipment
```

*Say:* the database only ever sees ciphertext for serial numbers, access notes and landlord details; the
key is held by the API, never by the database. The constraint `ck_equipment_serial_encrypted` makes the
database refuse a clear-text serial number, even from the administrator.

## 6. Seals: proof that the trusted record was not changed

```sql
SELECT table_name, record_id, publication_id, algorithm, key_id, left(digest, 16) AS digest
FROM audit.integrity_seal WHERE record_id = :'site';

SELECT check_id, checked_at, started_by, records_checked, verified, mismatched, unsealed, missing
FROM audit.integrity_check ORDER BY check_id DESC LIMIT 3;
```

*Say:* the seal is an HMAC-SHA256 of the record under a key the database never holds. The `jobs`
container (`system:jobs`) checks every record against its seal every hour; a change made directly in
the database appears as `mismatched` and raises an alert.

## 7. Audit chain: every action, linked

```sql
SELECT event_id, occurred_at, event_type, username,
       left(prev_hash, 12) AS prev_hash, left(event_hash, 12) AS event_hash
FROM audit.audit_event ORDER BY event_id DESC LIMIT 5;

SELECT anchor_id, last_event_id, left(last_hash, 12) AS last_hash, anchored_by, anchored_at
FROM audit.chain_anchor ORDER BY anchor_id DESC LIMIT 3;
```

*Say:* each event's `prev_hash` is the `event_hash` of the one before, so editing, deleting or
re-ordering any event breaks the chain from that point. The chain head is also anchored here and in a
file on a separate volume, so cutting off the newest events is detected too.

## 8. Accounts: no password is stored

```sql
SELECT username, role, is_active, left(password_hash, 10) AS stored, must_change_password
FROM app.users ORDER BY user_id;
```

*Say:* only an Argon2id hash is stored (`$argon2id$`). The application account cannot even read this
column (checked by `app.db_checks`).

## 9. The database defends itself

Try to change the newest audit event (the value written is the same, so nothing would change even if it
were allowed):

```sql
UPDATE audit.audit_event SET message = message
WHERE event_id = (SELECT max(event_id) FROM audit.audit_event);
```

Expected: `ERROR: audit evidence cannot be changed or deleted (table audit_event)`, raised by a trigger,
for the administrator too. Leave with `\q`.

What the application account itself may and may not do is checked in one command (47 checks):

```
docker compose exec api python -m app.db_checks
```

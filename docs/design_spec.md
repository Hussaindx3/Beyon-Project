# D3 – System Design Specification

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Hussein Abdullah (202204456) |
| **Version** | 0.41 draft, 29 October 2026 (the tunnel's door serves the dashboard only, DC-48, TC-55) · 0.40, 29 October 2026 (fixes before the UAT: scores cut down, never rounded up to 100; AN-05 only for an upload of at least 90% of the trusted sites; DC-45, TC-53 run on the laptop; the Deep check's corrections decided by the API, the same for every role, and its run list opening on the new run, DC-46, TC-54) · 0.39, 28 October 2026 (TC-43 and TC-44 run on the laptop; TC-45 to TC-52: the dashboard pages of DC-34 to DC-41, a check before the UAT) · 0.38, 28 October 2026 (web access for invited e-mails through Cloudflare, with the tunnel's own Nginx door and each visitor's address, DC-42; live panels on the Security and Audit log pages, DC-43; a one-hour sign-in that a refresh keeps, DC-44; TC-42 to TC-44) · 0.37, 26 October 2026 (the dashboard's Monthly data page, DC-33; its Home page, DC-34; any file chosen for the monthly upload or a check, DC-35; one issue in full, DC-36; a run's quality score, DC-37; one site in full, DC-38; a quick and a deep check, DC-39; accounts and devices, DC-40; the audit log explorer, DC-41) · 0.36, 25 October 2026 (backup and restore drill, DC-32; TC-40; F-22: a first installation stopped at migration 0010) · 0.35, 25 October 2026 (links checked without opening them, DC-30; machine learning beside the behaviour rules, DC-31; TC-38 and TC-39) · 0.34, 25 October 2026 (intrusion detection with Suricata and its alerts in the audit chain, DC-29; detector SB-11; TC-36 and TC-37) · 0.33, 22 October 2026 (TC-34 and TC-35: the network exposure check and the Wireshark captures) · 0.32, 21 October 2026 (TC-33: RAN Guard installed, used and removed by a new standard account) · 0.31, 20 October 2026 (the file guard runs on the staff computers as RAN Guard, DC-27; its Downloads watcher and content rules, DC-28; its reports reach the audit chain, DC-26; TC-30 to TC-32) · 0.30, 13 October 2026 (evaluation completed: EM-01 to EM-11 against their targets and RQ1 to RQ5, section 5k) · 0.29, 13 October 2026 (any sheet, any name, checked from Swagger or the dashboard, DC-24; a department's sheet checked as it is, DC-23; import of another team's site sheet, DC-22; a damaged line of the audit-chain anchor file is now reported as such, F-13; M2 review decisions: section 8, DC-21; full evaluation run on the laptop; site access and landlord details, VR-11 to VR-14, TC-29) |
| **Review** | Milestone M2, 7 October 2026 (mentor and academic supervisor) |
| **Related** | D2 threat model (`docs/threat_model.md`), data dictionary (`docs/data_dictionary.md`) |

This document fixes the design decisions that the remaining build weeks depend on: the database layout and roles, the API contract, **who may do what** (the RBAC matrix), and how every security requirement will be tested. Items marked *(to confirm)* need the mentor's input; the mentor's answers of 4 October are in Section 7 and the decisions of the M2 review (7 October) in Section 8.

---

## 1. Design changes since the proposal

| # | Change | Reason |
|---|---|---|
| DC-1 | Records are never edited directly. `PATCH /sites/{id}` is replaced by the correction workflow (`POST /corrections` → approve by a second engineer). | A direct edit endpoint would bypass the four-eyes rule (SR-05). Every substantive change now has a proposer, an approver, a source and a justification. |
| DC-2 | A one-off `migrate` service holds the database administrator password; the API never does. | Threat-model finding F-01 (fixed 28 Sep). |
| DC-3 | Data Analysts see only the correction requests they created; engineers and auditors see all. | Proposed values can contain precise coordinates that Analysts are not entitled to see (object-level authorisation, API1:2023). |
| DC-4 | New admin endpoints to unlock and disable accounts. | Threat-model finding F-07 (lockout can be abused), and immediate removal of access for leavers. |
| DC-5 | Two test cases added: TC-16 (invalid input is not echoed) and TC-17 (the API cannot use administrator credentials). | Regression tests for F-02 and F-01. |
| DC-6 | Refresh tokens are not implemented; users sign in again after 15 minutes (one hour since 28 Oct, DC-44). | Keeps the token design simple and short-lived for the prototype; can be added later without changing the API. |
| DC-7 | Passwords set by an admin (new account or reset) or generated on the command line are **temporary**: until the user replaces them, every endpoint except `/auth/me`, `/auth/logout` and `/auth/change-password` answers 403 "Password change required", and after 24 hours (`TEMP_PASSWORD_HOURS`) they no longer sign in. `POST /auth/login` returns `password_change_required`; test case TC-18 added. | Threat-model finding F-09 (found in manual testing, 29 Sep): an admin who knows a user's password could act under that user's name, for example approve a correction as an engineer, which would defeat the four-eyes rule. |
| DC-8 | Data reaches `core` only through **publication** of a reviewed corrected run (`POST /publications`, Engineer only, new permission `core:publish`). Each rule in the catalogue states whether it blocks publication; blocked records and every record that depends on them are held back and listed with their reasons; the publication is refused if the rules or approved corrections changed since the run was reviewed. Test cases TC-19 and TC-20 added. | Keeps untrusted data out of the trusted tables (NFR-04 extended), and makes sure that what an engineer reviewed is exactly what is published (no time-of-check/time-of-use gap). |
| DC-9 | `audit.integrity_record` (one row per record with a changing `verification_status`) is replaced by three append-only tables: `integrity_seal` (a new seal every time publication writes a record), `integrity_check` (one row per sweep) and `integrity_alert` (one row per problem found). Seals are made from what the database actually stored, in the publication transaction. | Evidence tables must never be updated (SoD-3), so verification results are added as new rows instead of overwriting old ones; sealing what was stored avoids false alarms from type conversion. |
| DC-10 | `audit.audit_event` and `audit.security_event` are merged into **one hash-chained event table**: every line of the security log becomes an event. `GET /security/events` shows its warnings. Risk scores and triage status (W6) go into a separate table, because evidence rows are never updated. Chain verification is `POST /audit/verify-chain`, because a successful check writes a new anchor. | One chain is simpler to verify and cannot be split; every security event is captured automatically, so a new event type can never be forgotten. |
| DC-11 | Every password and key is a **Docker secret** (a file under `/run/secrets`), not an environment variable: `db` gets the administrator password, `migrate` the administrator and application passwords, `api` the application password and its three keys. `python -m app.make_secrets` creates the files from `.env` and can then remove them from it. | Threat-model finding F-06: environment variables are visible to `docker inspect` and to every process in the container. |
| DC-12 | **Nginx** is the only published service (`https://127.0.0.1:8443`; `http://127.0.0.1:8080` only redirects). It terminates TLS 1.2/1.3 with a lab certificate (`python -m app.make_cert`, Docker secret), adds the security headers and CSP, limits login attempts and upload size a second time, and sets the client address the API trusts. The API is no longer published; networks are split into `edge` (proxy, API) and `backend` (API, database, migration; no internet). | SR-08 and SR-13: credentials must not cross the network in clear text, browsers need protective headers, and a single, hardened entry point is easier to protect and test (ZAP in W7). |
| DC-13 | No region-based restrictions: an engineer may work on sites in every region. | Mentor review, 4 Oct: engineers are not responsible for particular regions. Authorisation stays role-based only, which is simpler to test; misuse across regions is still covered by the four-eyes rule and the audit log. |
| DC-14 | Serial numbers are **encrypted at rest in the API** with AES-256-GCM (`backend/app/field_crypto.py`), not with pgcrypto as first planned. They are encrypted in every table that holds them (raw uploads, correction requests, `core`); CHECK constraints make the database refuse clear text. A new key, `DATA_ENCRYPTION_KEY`, goes to the API and to the `migrate` job, which encrypted the rows already stored (migration `0010`). Integrity seals cover the decrypted content. Coordinates stay masked by role but are not encrypted. New endpoint `GET /sites/{site_id}/equipment`; test case TC-21 added. | pgcrypto runs inside the database server, so the key and the clear values would reach the server with every query and could appear in its activity view and logs (PostgreSQL documentation, pgcrypto "Security Limitations"); in the API the database never sees either. Sealing the content means encrypting stored rows, or rotating the data key later, does not break any seal. Coordinates keep their database range checks and are needed for duplicate-site and (W6) location checks; a mast's position is also physically visible. |
| DC-15 | A separate **`jobs` container** (`python -m app.jobs`) runs the integrity check, the audit-chain anchoring and the clean-up of expired token revocations every hour (settings `INTEGRITY_CHECK_MINUTES`, `AUDIT_ANCHOR_MINUTES`, `TOKEN_CLEANUP_MINUTES`). It has no port, is only on the `backend` network, acts as `system:jobs` and holds neither the token key nor the administrator password. `ran_app` gets DELETE on `app.revoked_tokens` only, guarded by a trigger (migration `0011`); test case TC-22 added. | Checks that depend on someone clicking are not monitoring: a change made directly in the database must be found even if nobody looks (SR-06, SR-07), and the revocation list must not grow for ever (F-08). A separate container keeps long-running work out of the request path and away from the internet-facing network. |
| DC-16 | **Anomaly detection compares an upload with the trusted data** before it is published, with eight rule-based detectors in a versioned catalogue (`backend/quality/anomaly_catalogue.yaml`, AN-01 to AN-08). Each finding has a score; a site's risk is the sum, at most 100 (High ≥ 70, Medium ≥ 40). Findings can be triaged as confirmed or false positive (note required, logged). Endpoints are `POST /anomalies/runs` (not `/anomalies/run`, to match `/validation/runs`), `GET /anomalies/runs`, `GET /anomalies`, `POST /anomalies/{id}/triage` and `GET /risk/scores`, with the permissions already in the matrix. Isolation Forest is not used yet. Test case TC-23 added. | Validation rules catch values that are wrong; what a tamperer, a replayed old file or a broken export leaves behind is usually valid but different from what was trusted, so the comparison with `core` is the stronger signal. Rules are explainable to engineers and testable against an answer key, which the D1 decision asked for (rules first, Isolation Forest only if time allows). Triage keeps findings as leads, never as proof (R-S10). |
| DC-17 | **Behaviour analysis of the audit log**: nine detectors (`backend/app/behaviour_rules.yaml`, SB-01 to SB-09) read the whole hash-chained log and store findings in `app.security_finding` (unique fingerprint, so a finding is never stored twice); the jobs container runs it every hour. Per-user risk (sum of scores of the last 30 days, at most 100) is visible to Admins and Auditors only. A new permission, `security_findings:triage`, is held by the **Auditor only**, never for a finding about themselves (SoD-6). All services restart by themselves (`restart: unless-stopped`). Test case TC-24 added. | Each event is harmless on its own; the risk is in the pattern (a burst, a pair, the time of day). Reading the whole chained log keeps the analysis deterministic and tamper-evident. Triage by an independent role keeps people from clearing their own record (R-S10); after a reboot on 5 Oct the API stayed down until started by hand, hence the restart policy. |
| DC-18 | **The dashboard is a separate Streamlit container that reads the existing API endpoints with the user's own token** (section 5i), instead of two new endpoints `GET /dashboard/quality` and `GET /dashboard/security`. `dashboard:quality` and `dashboard:security` now decide which pages are offered; what each page may read is still decided by the API, endpoint by endpoint. The container has no secret, no volume, no published port and no route to the database; Nginx serves it at `/dashboard/` with its own content policy. Test case TC-25 added. | Two summary endpoints would have repeated permissions, masking and logging that the API already enforces and tests, and would have needed their own tests. Reading the same endpoints as any other client means the dashboard can never show more than its user may see, and a compromised dashboard gains nothing it could not get with that user's token. |
| DC-19 | **Exports are always masked, for every role**, and need a new permission `data:export` (RAN Engineer, Data Analyst, Auditor; not Admin or Intern) **plus** the read permission of the data. Four CSV exports (section 5j): published sites, published equipment, the issues of a validation run, the findings of an anomaly run. Every export is logged; behaviour detector SB-10 reports five exports by one person within 30 minutes, and SB-07 now also counts exports out of hours. Test case TC-26 added; TC-11 closed. | A file leaves the system's control: it is e-mailed, copied and kept in Downloads, where no role check, masking or logging applies any more. So a file carries the least sensitive form even for an engineer, who can still read a precise value through the API, one site at a time, where it is checked and logged. A separate permission keeps bulk extraction away from roles that only need to look (Intern) or that have no data role (Admin, SoD-2), and makes data leaving the system visible in the audit log (R-S5). |
| DC-20 | **Site access information and landlord details are added to the site record, encrypted and masked** (mentor review, data dictionary v0.3): `access_info`, `landlord_name`, `landlord_phone` in `staging.sites` and `core.sites` (migration `0014`), encrypted like serial numbers with CHECK constraints against clear text. RAN Engineers see them in full; Admin, Analyst and Auditor see `(provided)` (phone: last 4 digits), so a gap is still visible; Interns see nothing; exports always masked. Four new rules (catalogue 1.2): VR-11 access missing, VR-12 landlord missing, VR-13 phone format, VR-14 5G cell without a 4G anchor; all published with a warning, not held back. The values are invented (numbered landlords, a phone format no real number has). Test case TC-29 added. | The mentor named missing access and landlord information as the most common gap, so the system must measure it. Access notes describe physical security and landlord details are personal data (Bahrain PDPL, Law No. 30 of 2018), so they get the same protection as serial numbers. A site is still correct without them, so the gap is reported rather than blocking publication. Seals made before the new columns stay valid because an empty later-added column is not part of the sealed content. |
| DC-21 | **Corrections stay approved by a second RAN Engineer; the Admin does not approve data changes** (M2 review, 7 Oct; section 8). The mentor's suggestion that the Admin approves was not adopted. | Separation of duties (SoD-1, SoD-2; NIST SP 800-53 AC-5; ISO/IEC 27001:2022 control 5.3): an account Admin who could also approve could create an account, propose a change with it and approve it. Collusion between two engineers is watched by SB-06 (mutual approvals), and every proposal and decision is in the hash-chained audit log. No code change. |
| DC-22 | **Another team's site sheet can be imported into the data dictionary** (`tools/import_site_list.py`, 13 Oct). A sheet with one row per site (3G/4G/5G site IDs, name, province, coordinates, coverage, cabinet, power, sharing, media, structure, ownership) is mapped onto the six tables; what the sheet does not hold (status, dates, sectors, cells, equipment, links) is invented with a fixed seed, and unknown values are left empty so that the rules report them. It also writes a copy with one known error of each type and a regional next-month export, so a department's own list can be put through the whole workflow. The workbook is untrusted input: `.xlsx` or `.csv` only, at most 20 MB, parsed only with defusedxml, values only (no formula is evaluated), control characters removed; the sheet's own IDs stay in `id_map.csv` outside the tool. | Unifying each department's copy of the data was the original task of the placement (Week 1); the importer shows it on a real layout. Fields of the sheet that the rules do not cover yet (sharing, ownership, power, tower height) are listed in the import report as questions for the data owner, not turned into rules before their meaning is confirmed. |
| DC-23 | **A department's sheet can also be checked as it is** (`tools/check_site_sheet.py`, rules in `backend/quality/sheet_rules.yaml`, 13 Oct). Fifteen rules name the sheet's own columns (completeness, unique and well-formed IDs, 3G/4G/5G IDs of one site, coordinates inside Bahrain, a site recorded twice, a site far from its town, agreed value lists, tower height, contradicting fields) and three generic checks run on any sheet (formula text, hidden characters, repeated rows). Problems are reported with the row number Excel shows, in the console and in an Excel report; a severity `Review` marks fields that disagree where the owner must decide. | The import (DC-22) has to invent what a site sheet lacks, so its findings are partly the generator's; the department's own file should be tested as it is. Checking the sheet in its own layout reports only the sheet's problems. Rules that contradict the data owner's meaning are `Review`, not errors, until confirmed. |
| DC-24 | **Any sheet can be checked from Swagger or the dashboard** (`POST /sheets/check`, page "Check a sheet", 13 Oct). One .xlsx or .csv file with any name and layout, at most 20 MB; the same rules as DC-23 (the reading and checking moved to `backend/quality/sheets.py`, shared by the API and the tools). The answer gives the counts by severity, every rule with its count, the rules skipped for missing columns and the first 1,000 problems (most severe first) with their Excel row. Nothing is stored and nothing goes on to the trusted tables; the log records who checked a sheet and the counts, never the file name or a value. Permission `datasets:upload` (Engineer, Analyst). The dashboard takes uploads for this page only (20 MB) and passes the file to the API unopened. | The upload of the six RAN files (`POST /datasets/upload`) must stay strict, because that data goes on towards `core`; a department's file has its own name and layout, and supervisors and engineers need to check one without the command line. Accepting any file makes the checker an attack surface, so its work is bounded whatever the content (F-14, T-43). |
| DC-25 | **Practical cyber-security tools at the edges of the system** (mentor's recommendation; tools approved 18 Oct; plan in `cyber_tools_plan.md`, section 9). Five phases: network exposure check (Nmap, Wireshark), a file guard that scans every upload before it is opened (ClamAV, oletools, YARA, quarantine), intrusion detection (Suricata) with its alerts on the dashboard, a link check, and an Isolation Forest compared with the rules. Defensive only, in the local lab only; no offensive frameworks and no real malware (EICAR and a harmless macro as test samples). | The framework protected the data inside the system; files, links and the network around it were covered only by type checks and the design. Established tools add defence in depth there and let the student, who studied networking and cyber security, show both in practice. |
| DC-26 | **RAN Guard reports blocked files to the framework** (`backend/app/guard_reports.py`, 20 Oct). An Admin enrols a computer (`POST /guard/devices`, permission `users:manage`) and gets a device token once; the computer sends `POST /guard/reports` for every blocked or suspicious file, and each report becomes a `guard_file_blocked` or `guard_file_warning` event in the audit chain (seen with `GET /audit/events`). The device token is signed like a user token but for its own audience (`ran-guard-device`) and scope, so it opens no user endpoint and a user token cannot report; it can be revoked (`POST /guard/devices/revoke`). Reports carry only the SHA-256, real type, extension, verdict and reason codes (closed lists), never the file name or content, and are rate-limited (60 per minute per client). On the computer the token is kept encrypted with Windows DPAPI and only the framework's certificate is trusted (pinning); unsent reports wait in an outbox. | The mentor asked for one place where the company sees what was blocked on every computer. Reusing the audit chain gives tamper evidence without a new table; separate token audiences keep a stolen device token from opening user data; reason codes instead of free text keep personal data and log injection out of the chain. One shared signing key for user and device tokens and no per-device key rotation are accepted for the lab (future work). |
| DC-27 | **The file guard runs on the staff computers (RAN Guard), not only at the upload points** (19 and 20 Oct; changes the file guard of DC-25). RAN Guard is a Windows program (`backend/guard`, built into `RAN Guard.exe`; per-user installer, no administrator rights) that scans a file before it opens: real type from the first bytes, macros with oletools (any macro blocked, a damaged Office file blocked), the project's own content rules (DC-28) and Windows Defender (`MpCmdRun`, report only). It is reached from the right-click menu ("Scan with RAN Guard") and, once the user turns it on in Settings > Default apps, on every double-click of an Office, PDF or ZIP file. A clean file then opens with the program that opened it before, a blocked file has no Open button, and the file is hashed again just before opening so it cannot be swapped after the scan. Verdicts: CLEAN, WARNING (the user decides) or BLOCKED. The upload points keep their own checks (real type, no macro part, size limits); ClamAV in a container at the upload points is deferred. | The mentor's example was a user double-clicking a workbook on a company computer: that is where a malicious file does its harm, before the framework ever sees it. Windows Defender is already on every company computer and updated daily, so RAN Guard adds what it lacks (the company's policy on macros, the content rules, a clear verdict before opening) instead of shipping signatures of its own. The upload points already refuse macros and wrong types, so a second scanner there adds less than the computers gain. Windows protects each file type's default program, so RAN Guard cannot make itself the default: the user turns it on once. |
| DC-28 | **Downloads watcher and content rules** (20 Oct; RAN Guard 1.1.0 and 1.2.0). *Watcher* (`guard/watch.py`): every new file in the user's Downloads folder is scanned as soon as its download has finished (browser temporary names ignored; size and time unchanged between two looks, every 2 s); only BLOCKED and WARNING open the RAN Guard window and clean files stay quiet; one watcher per user (a named mutex); it only reads, never moves or deletes a file; it starts at every sign-in from the user's `Run` registry key, is started by the installer and removed by the uninstaller. *Content rules* (`guard/rules/workbook.yar`, YARA; `guard/content.py`): six rules for Office packages, run on the file and on every part unpacked: Excel 4.0 macro sheet, DDE link and link to a network share are blocked; link to another workbook, embedded object and ActiveX control are warnings. Unpacking is limited (50 MB per part, 200 MB in all, 5,000 parts), and a package that cannot be fully checked (beyond the limits, damaged or password-protected) is blocked. Every reason code is accepted by the API and named on the dashboard, and a test keeps the two lists in step. | A warning that comes when the file lands comes before the double-click; a window for every clean file would teach users to close windows unread (alert fatigue). Macros and known malware were already covered by oletools and Defender; DDE links, Excel 4.0 macro sheets and network-share links (which can send the user's Windows sign-in hash to another server) were not. The limits keep a small "zip bomb" from stopping the computer, and a package that cannot be opened is treated as unsafe because a password is a common way to hide malware from scanners. The `Run` key is also where malware makes itself start again, so RAN Guard uses it openly: its own name, a quoted path, visible in Task Manager, removed on uninstall. |
| DC-29 | **Intrusion detection with Suricata, and its alerts in the audit chain** (22 and 25 Oct; phase 3 of `cyber_tools_plan.md`). `tools/ids_scan.py` runs Suricata 8.0.7 (Docker image `jasonish/suricata:8.0.7`) with the ET Open rules and six rules of the lab (`infra/suricata/ran-lab.rules`, SIDs 9100001 to 9100006): on saved captures with no network (`--network none`) and read-only inputs, or with `--live`, on demand, inside Nginx's network (`--network container:<proxy>`, `NET_ADMIN`, no published port). `tools/lab_scenarios.py` sends three scripted attacks to the lab's own address only. After a live run the API container imports the alerts (`docker compose exec api python -m app.ids_import live`): each group of alerts (one rule between the same two addresses) becomes an `ids_alert` warning in the audit chain, written as `system:ids`, and detector SB-11 turns it into a security finding about the system (score 50). The Security page shows each finding's source (Network (Suricata) or Audit log), a filter on it and an Open network alerts figure. | On 8443 everything is encrypted (TLS 1.3), so a sensor outside the lab sees only that connections were made; the readable traffic exists only between Nginx and the API, which is where a company places a sensor: after the device that ends TLS. The sensor needs a capability that no service of the lab gets, so it runs only when started, never with `docker compose up` (a Compose profile was planned; a command started by the tool was enough). Importing inside the API container needs no new endpoint and no password, and taking a name instead of a path keeps the import away from the secrets. In the audit chain a network alert is evidence like any other: it cannot be removed without breaking the chain. Only the rule, the addresses and the time are kept, never the traffic. The subject `system` keeps network alerts out of user risk, because behind the proxy the address is Nginx's, not a person's. |
| DC-30 | **Every link is checked without being opened** (25 Oct; phase 4 of `cyber_tools_plan.md`, the mentor's first point). `backend/quality/links.py` judges a link on its text alone: BLOCK for any scheme other than https, http and mailto (`javascript:`, `data:`, `file:`, `ms-msdt:`, `search-ms:` and every unknown one: deny by default), a network share, or a name on the local block list (`link_blocklist.txt`, kept by hand); WARN for http, an IP address (also written as one number or in hexadecimal), a look-alike name (`xn--` or letters from another alphabet), a user name before `@`, a link shortener, an unusual port, a very long link or one that cannot be read; ALLOW otherwise. The text is first cleaned as a browser cleans it. A link's user name and password are never repeated. It is used in three places: the sheet check (new rules SG-04 *Link that must not be opened*, High, and SG-05 *Link to check before opening it*, Medium, version 1.1 of `sheet_rules.yaml`) for links written in cells, `HYPERLINK` targets and links attached to cells, with their counts in the audit chain; RAN Guard 1.3.0, for the links in every part of an Office file and in Internet shortcuts (`.url`), with new reason codes `dangerous_link` and `link_to_check`; and RAN Guard's Check a link window in the Start menu, which has no Open button. | A checker that opened links could be made to reach internal addresses (server-side request forgery) or to confirm to an attacker that the link was read, so the text is all it sees. Deny by default, because attackers use the rarely known program handlers (`ms-msdt:` was the "Follina" attack, CVE-2022-30190). A file that loads a template or object from the internet when it opens needs no click and no macro (template injection, MITRE ATT&CK T1221), so it is blocked even when the address looks harmless. Links written as plain text in a cell are checked in the sheet check, where the data itself is reviewed, but not by RAN Guard, which protects the person opening the file and so checks what can be clicked. |
| DC-31 | **Machine learning beside the behaviour rules, as an evaluation only** (25 Oct; phase 5). `tools/behaviour_ml.py` runs an Isolation Forest (scikit-learn, 300 trees, fixed seed) on per-user, per-hour counts from the audit log and compares it with the rules on the simulated month of `tools/evaluate.py`, to which two scenarios just below the rules' thresholds were added; the result is in `docs/evaluation.md`, section 4 (EM-09). It is not part of the running system. | The rules are explainable, versioned and reviewed; the forest says only that an hour is unusual, and it must be told what share of hours to flag, which on real data cannot be set by knowing the answer. Measuring it beside the rules shows what it adds (activity just below a threshold) and what it costs (false alarms as the share grows) without letting an unexplained score act on people (R-S10). |
| DC-32 | **A backup and restore drill instead of a written procedure only** (25 Oct). `tools/restore_drill.py` saves the anchor file, makes the backup, restores it into a scratch database on the same PostgreSQL, compares every table, reads the copy with the lab's keys inside the API container (`backend/app/restore_check.py`, read only), restores it again with the runbook's command and runs the migrations on an empty database; the runbook makes it a monthly task. Migration `0010` now names the fields of its own revision (F-22). | The restore had been written down on 13 Oct but never tried, and a backup that cannot be restored, or only with keys that were not kept, protects nothing. Restoring over the running lab would replace every table, so the drill uses a copy. Preparing it found that a new laptop could not be installed (F-22) and that backups were not ignored by Git (F-23). |
| DC-33 | **The monthly workflow on the dashboard** (page *Monthly data*, 25 Oct). The six steps of a month (upload, check, anomalies, correct, check again, publish) are done on one page through the API as the signed-in user: the steps of the chosen upload as figures with the next one named, the issues of a run on screen, a correction proposed from an issue, decided by another engineer only, and the publication with what it held back. Work that takes long (a run, a publication) is given 5 minutes. A step not done before the upload was published is shown as *Skipped* (26 Oct), never as the next step. | Until then each step needed the API's `/docs` page, which engineers would not use every month. The page decides nothing: every action is the API's (roles, four-eyes rule, seals), and the page offers only what the role may do. |
| DC-34 | **A Home page as the first page after sign-in** (26 Oct). Figures in three rows (trusted data; this month; risk and security) and *Your tasks*: one sentence per thing that waits for the user, each a link to the page that does it. Each request is made only if the role may make it, about ten in all; a correction waits for an engineer only if someone else proposed it, and a security finding for an Auditor only if it is not about them. | People opened the dashboard on *Data quality* and had to look through every page to know what needed them. A task list made from the API's own answers shows the four-eyes rule and the independent review at work, instead of offering tasks the API would refuse. |
| DC-35 | **Any file can be chosen for the month's upload or for a check** (26 Oct). On *Monthly data* the file picker takes any file. Six CSV files are sent together as the month's data under any names: the API recognises each table by its first row, which must be exactly that table's columns (`app/loader.py`), and refuses a file that is not `.csv`, two files of one table, or a missing table, naming the table or the file's position, never the uploaded name or any content. One Excel (.xlsx) or CSV file on its own is checked as a sheet (`POST /sheets/check`, DC-24) and kept nowhere. Any other kind of file is refused on the page with the reason (macros, old Excel format, not a sheet) and is never sent; the chosen names are shown only in a table, neutralised. | Engineers keep a month's files under their own names, and a picker limited to six exact names looked broken. The names were never the protection: the content checks are (columns, UTF-8 text, size, rows, all or nothing), so recognising a table by its columns is stricter than by its name. Accepting any kind of file for storage would be an unrestricted upload (CWE-434), so only the two checked kinds go to the API, and the API checks their real content whatever the page decided. |
| DC-36 | **One issue in full** (26 Oct). Selecting an issue on *Monthly data* shows its severity, quality dimension (in one sentence), whether its rule blocks publication and its status; what is wrong and what to do; the record field by field as uploaded beside the trusted data now, with the fields the issue names and the values that changed marked; a warning when the ID appears more than once in the upload or when the trusted record fails its seal; the other issues on the record; and the corrections already proposed for it. The correction form stays under it. One request (`GET /validation/issues/{id}`) gives all of it. | An issue alone ("latitude 62.1 is outside Bahrain") did not show what the rest of the record says or what the trusted data held before, so a correct value had to be looked up elsewhere. The API builds the view, so sensitive fields are masked for the role on the server (OWASP API3) and an Analyst still sees only their own corrections; a trusted value read for the comparison is checked against its seal, as every read of `core` is. |
| DC-37 | **A quality score for every check** (26 Oct; `backend/quality/score.py`, page *Data quality*). Each quality dimension of the rule catalogue (ISO/IEC 25012) gives a part: the share of the upload's records with no issue of that kind. The score is their weighted mean (completeness and validity 20% each; consistency, uniqueness and referential integrity 15%; currentness 10%; standardisation 5%), graded Good from 90 and Fair from 75 like the sheet check's score (DC-24), and never Good while a High issue is left. The page shows it as the same ring and bars as *Check a sheet*, with one decimal, the score of the earlier runs as a line, issues placed at their site's region through the upload's own links (cells, sectors, equipment, links), and clean records by table. | A count of issues does not say how much of the data is fit for use: one site with ten issues is not ten bad sites. Counting records keeps the score comparable between uploads of different sizes and between a run as uploaded and with its corrections. The weights are a stated choice, not a measured truth; they are in one place and can be reviewed. Near 100 a small change matters, so the line's axis starts just under the lowest score and the ring shows one decimal. The API computes it and returns counts only, so no record value leaves it. |
| DC-38 | **One site in full** (26 Oct; page *Site profile*, every role). Choose a published site (by region, then by typing part of its ID or name; a link can name it with `?site=`): its status, region, type, numbers of sectors, cells, links and equipment, and one word for the seals of all those records (the worst wins, with a red message when one was changed outside publication); the trusted record field by field; its network and equipment; and its history: the issues found on it in every upload, their corrections and its anomaly findings. Masking stays the API's (`GET /sites/{id}`, `/equipment`); the two new endpoints return no sensitive field. | People asked "what do we know about this site?" and had to look in four pages and the API. One page shows how a problem was found, corrected by one engineer, approved by another and published, which is the project's story told on one record. The history is split by permission inside one answer (property-level authorisation): an Intern or an Admin gets the site but not the data work on it (an Admin manages accounts, SoD), and an Analyst sees only their own corrections, as everywhere else. |
| DC-39 | **A quick check and a deep check** (26 Oct; *Monthly data*, Check tab). **Quick check** (seconds): only the rules that block publication run, on the upload with its approved corrections, and the same quality gate as publishing (`quality/publish.py`) says how many records would be published and held back, by table and by reason in words; nothing is stored. **Deep check** (takes longer): a stored run of every rule (with the approved corrections when there are any), an anomaly run against the trusted data, and the run's score (DC-37), shown step by step and then as one summary. The three single steps stay under *One step at a time*. | Engineers asked "can I publish yet?" many times while correcting; a full stored run for each answer filled the run list and took longer. The quick check gives that answer from the very gate that will decide it (a test publishes and gets the same numbers), and stores nothing, so it cannot be published from by mistake: publishing still needs a reviewed, up-to-date corrected run. The deep check puts the whole review behind one button; every step is still the API's own, as the user, and logged. |
| DC-40 | **Accounts and devices on the dashboard, passwords only in the command line** (26 Oct; page *Accounts and devices*, Admin). The page lists the accounts with their state in words and counts them; an Admin changes a role, disables (after ticking that every session ends), enables or unlocks an account, never their own (SoD-4, refused by the API too). It lists the RAN Guard computers from the audit chain (enrolled, revoked, expired) and revokes a token. Accounts and passwords are made with `python -m app.users create --temporary` and the new `reset`, the password typed hidden (pasted from the clipboard), temporary, and both written to the audit chain (`actor=cli`). | A page that made accounts would have to put a password on a screen, where it can be seen, photographed or left in a screenshot; the project's rule is that a password is never shown. Keeping that one step on the lab laptop costs little, as accounts are made rarely. Enrolment stays on the laptop for the same reason: a device token must never pass through a browser (it goes by USB). Everything else an Admin does weekly is on the page, each action the API's own and logged. |
| DC-41 | **An audit log explorer** (26 Oct; page *Audit log*, Auditors and Admins). The period (24 hours to 90 days) in figures (events, warnings and errors, users, event types, and the newest whole-chain check: *Intact*, *Broken* or *Not checked yet*), events per Bahrain day, the most frequent event types, and the newest 500 events that match the filters (severity, event type, user, words in the message). Selecting an event shows its place in the chain: its own seal recomputed with the chain key, its link to the event before, the two hashes shortened and the key ID. | The audit chain was the project's strongest evidence but could be read only through the API, a type and a user at a time, and its protection could be shown only as a whole-chain check. One event's own check makes tamper evidence visible at the moment of a demo or an investigation: an edited event reads *Broken* while the events around it stay *Intact*. Words are matched literally from a fixed character set, so a search cannot become a pattern or an injection; the page and the API both refuse anything else. |
| DC-42 | **Web access for invited e-mails through Cloudflare** (27 and 28 Oct; `https://lab.ranguard.tech/dashboard/`, `docs/handover/web_access.md`). `cloudflared` on the laptop dials out to Cloudflare, so no port is opened; Cloudflare Access e-mails a one-time code only to the addresses on the policy *Invited only* (default deny, 8-hour session), then the lab's own sign-in follows. Nginx gets a second HTTPS door for the tunnel only, port 444, published on `127.0.0.1:8444`: there, and only there, the visitor's address is taken from Cloudflare's `CF-Connecting-IP` header when it is an address; on 8443 the header is ignored. That address (`$visitor`) keys Nginx's login limit and is passed to the API and the dashboard. The `/dashboard` redirect now carries no host or port. The tunnel starts by hand, on the home network only. | Supervisors and UAT testers can open the lab in a browser with nothing to install, and two independent locks (a listed e-mail, a personal lab account) stand before any data. Without its own door every web visitor would arrive from the laptop's own address: one person's wrong passwords would block everyone at Nginx's limit, and the audit log could not tell visitors apart. Reading the header on 8443 instead would let anyone choose their address, including a Tailscale guest. The redirect named port 8443, which does not exist on the web address. The approval of Information Security covers Tailscale only, so no one else is invited until the written request of 28 Oct is approved. |
| DC-43 | **Live panels** (28 Oct; pages *Security* and *Audit log*). A switch, off by default, shows the 10 newest warnings (Security) or events (Audit log), read again every 15 seconds as the signed-in user, with when they were read (Bahrain time) and how many arrived since the switch was turned on. Only that panel is drawn again (a Streamlit fragment); turning the switch off forgets what was seen, and an ended session goes back to sign-in. | The lab was to be watched "in real time" during a demo or a test: a wrong password or a refused request appears within 15 seconds, with nothing to click. Reading on a timer only while someone asks keeps an open page from loading the API in the background; the reads are the same endpoints and permissions as the rest of each page, and nothing is kept between users (no cache). |
| DC-44 | **A one-hour sign-in that survives a refresh** (28 Oct). Tokens last 60 minutes (was 15; bounded 5 to 480). Nginx gives each browser a random identifier, `__Host-ran-browser` (16 random bytes from `$request_id`, HttpOnly, Secure, SameSite=Strict, no expiry date, so gone when the browser closes), only on the dashboard and only when the browser has none of that shape. At a full sign-in (never with a temporary password) the dashboard keeps in its own memory which token goes with that identifier; after a refresh it finds the token again and asks `GET /auth/me` whether it is still good, forgetting the browser if the API refuses. *Sign out* and a password change forget it; the store holds at most 500 sign-ins and drops expired ones. | A demonstration or a meeting lasted longer than 15 minutes, and a refresh (or a new tab) signed the presenter out. The token still never reaches the browser: the identifier is worth nothing outside this dashboard, no script can read it, and it leads to a token only while the API still accepts that token. One hour is within NIST SP 800-63B (AAL2 allows 12 hours); revocation by `jti` still ends a session at once on Sign out, a password change or a disabled account. |
| DC-45 | **Two fixes before the UAT** (29 Oct). (1) Every score and share is cut down, never rounded up, so only a perfect one reads 100: a run's score and its parts (`quality/score.py`), a sheet's score and parts (`quality/analysis.py`) and the number in the ring (`dashboard.logic.score_text`). (2) AN-05 (*Site missing from the upload*) applies only to an upload holding at least 90% of the trusted sites (`full_export_min_share` 0.9, was 0.5). | (1) A run with one High issue in 3,000 records scored 99.96 and read "100.0" beside the grade *Fair*, which looks like a fault. (2) The lab's trusted data holds two datasets; an upload of one of them holds exactly half of the trusted sites, so AN-05 reported every site of the other as missing: 997 findings and 997 "sites at high risk" on Home, which engineers in the UAT would read as an incident. A month's full export holds nearly every site (a few come and go). Accepted: an export cut short by more than 10% now counts as a partial upload, so this rule reports no site missing; its record counts still show on the Monthly data page. |
| DC-46 | **The Deep check, the same for every role** (29 Oct; found in the check before the UAT, F-31 and F-32). (1) `POST /validation/runs` takes `"apply_corrections": "if_any"` besides `true` and `false`: the API applies the batch's approved corrections when it has some (the run is *with corrections*) and none when it has none (*as uploaded*). The Deep check asks for it; the page no longer decides from its own list of corrections. (2) After a Deep check the run list is set to the new run, instead of having its choice removed. | (1) An Analyst's list of corrections holds only their own requests (least privilege), so for an Analyst the page found no approved correction and ran the upload as it came: 15 issues where an Engineer's Deep check of the same upload gave 14. Whether corrections exist is the API's to say, which keeps the rule that the API decides everything and tells the Analyst no more than a count, already shown by the Quick check. (2) With its choice removed, the page used the new run while the browser still showed the old run's name and sent it back at the next click, so an issue selected from the new run opened one of the old run. Accepted: the six steps at the top of the page still count an Analyst's own corrections only (what they may read). |
| DC-48 | **The tunnel's door serves the dashboard only** (29 Oct, before Cloudflare's gate is opened to any e-mail with a code). On port 444 Nginx answers `/dashboard` and `/dashboard/…` only; the bare address is sent on to `/dashboard/`, and every other path is refused with a JSON 404 before any location is chosen, so it never reaches the API. The rule reads the path as Nginx decoded and normalised it (`$uri`, so `/dashboard/../docs` is `/docs`). The laptop's own door (443, `127.0.0.1:8443`) is unchanged: the API, `/docs` and RAN Guard's reports. | Web visitors need only the dashboard, which talks to the API inside Docker, not through Nginx. With the gate open to any e-mail, anyone with a mailbox reaches whatever the door serves: the interactive documentation, switched on in this lab, listed every endpoint and its fields, and the API's sign-in and endpoints could be tried directly. Now the lab's sign-in page is the only thing behind the gate. Nginx's login limit now matters on the laptop's door only; a sign-in through the dashboard still meets the API's own limits and the lockout after 5 wrong passwords. |

---

## 2. Database design

### 2.1 Schemas

| Schema | Purpose | Status |
|---|---|---|
| `staging` | Raw uploads exactly as received, all text; insert-only | Built |
| `core` | Validated RAN data with types, keys, foreign keys and CHECK constraints | Built |
| `app` | Users, revoked tokens, validation runs and issues, correction requests, publications | Built |
| `audit` | Evidence, append-only (INSERT and SELECT for `ran_app`, trigger refuses UPDATE, DELETE and TRUNCATE for everyone) | Integrity seals, checks and alerts built; audit and security events W5 |

### 2.2 Tables

**Built** (see `backend/app/schema.py` and `docs/data_dictionary.md` for every column):
`staging.load_batch`, six `staging.*` tables, `core.controllers`, `core.sites`, `core.sectors`, `core.cells`, `core.equipment`, `core.transmission` (each with `last_publication_id`: which publication last wrote the record), `app.users`, `app.revoked_tokens`, `app.validation_run`, `app.validation_issue`, `app.correction_request`, `app.publication` (one per published run: who, when, catalogue version and fingerprint, counts, before/after figures) and `app.publication_holdback` (every record not published, with its reasons), `audit.integrity_seal`, `audit.integrity_check` and `audit.integrity_alert` (section 5c), `audit.audit_event` and `audit.chain_anchor` (section 5d), `app.anomaly_run` and `app.anomaly` (section 5g), `app.security_finding` (section 5h).

**Planned:** none. The dashboard (section 5i) stores nothing; it reads through the API.

### 2.3 Database roles

| Role | Privileges | Used by | Status |
|---|---|---|---|
| `ran_admin` | Superuser; creates schemas, tables and roles | `db` and `migrate` services only | Built |
| `ran_app` | `staging`: SELECT, INSERT · `core`: SELECT, INSERT, UPDATE · `app`: SELECT, INSERT, UPDATE (no DELETE, no DDL, except DELETE on `revoked_tokens`, where a trigger allows only entries of expired tokens); validation runs, publication records and anomaly runs insert-only; issues, corrections and anomaly findings may change only their status, decision or triage columns · `audit`: SELECT, INSERT only · 30 s statement timeout | API and `jobs` | Built |
| `ran_audit_ro` | SELECT on `audit` only | A separate verification job, if verification is moved out of the API | Optional |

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
| `core:publish` — move a reviewed, corrected run into the trusted `core` tables | ❌ | ✅ | ❌ | ❌ | ❌ |
| `integrity:verify` — run a verification sweep | ✅ | ❌ | ❌ | ✅ | ❌ |
| `integrity:read_alerts` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `audit:read` — audit events | ✅ | ❌ | ❌ | ✅ | ❌ |
| `audit:verify_chain` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `security_events:read` — security events, behaviour findings and user risk | ✅ | ❌ | ❌ | ✅ | ❌ |
| `security_findings:triage` — confirm or dismiss a behaviour finding (never one about yourself) | ❌ | ❌ | ❌ | ✅ | ❌ |
| `anomalies:run` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `anomalies:read` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `risk:read` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `data:export` — CSV files, always masked (the read permission of the data is needed as well) | ❌ | ✅ | ✅ | ✅ | ❌ |
| `dashboard:quality` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `dashboard:security` | ✅ | ❌ | ❌ | ✅ | ❌ |
| `users:manage` — create, disable, unlock | ✅ | ❌ | ❌ | ❌ | ❌ |
| `users:change_role` | ✅ ³ | ❌ | ❌ | ❌ | ❌ |

¹ Analysts cannot propose values for sensitive fields (coordinates, serial numbers), because they cannot see them.
² Never for a request the engineer proposed (four-eyes rule).
³ Never for the admin's own account; every role change is a high-risk audit event.

**Count:** 23 permissions. Admin 10, RAN Engineer 14, Data Analyst 11, Auditor 14, Intern 2. Nothing is allowed unless it appears in this table (deny by default).

### 4.2 Separation-of-duties rules

| ID | Rule | Enforced by |
|---|---|---|
| SoD-1 | The proposer of a correction cannot approve or reject it. | API check on `proposed_by` ≠ current user, **and** database constraint `ck_correction_four_eyes` (built) |
| SoD-2 | The Admin cannot change RAN data, corrections or validation results. | No data permissions in the matrix |
| SoD-3 | Nobody can change or delete audit or security evidence, through the API or directly with `ran_app`. | No endpoint exists; `ran_app` has INSERT and SELECT only; a trigger refuses UPDATE, DELETE and TRUNCATE for everyone; the hash chain reveals any change made with the trigger disabled (built) |
| SoD-4 | The Admin cannot change their own role or disable their own account. | API check; attempt logged as high-risk |
| SoD-5 | The Auditor is read-only everywhere except triage of security findings (verification runs only read and report). | Matrix; verification writes only alerts |
| SoD-6 | Nobody triages a security finding about themselves. | API check (logged as `sod_violation rule=SoD-6`) **and** database constraint `ck_finding_not_own` (built) |

### 4.3 Field-level visibility (property-level authorisation, API3:2023)

| Field | RAN Engineer | Admin, Data Analyst, Auditor | Intern |
|---|---|---|---|
| `latitude`, `longitude` | Precise (6 decimals) | Generalised to 2 decimals (about 1 km) | Generalised to 2 decimals |
| `equipment.serial_number` | Full | Last 4 characters (`****1234`) | Hidden |
| `sites.access_info`, `sites.landlord_name` (DC-20) | Full | `(provided)`, or empty if missing | Hidden |
| `sites.landlord_phone` (DC-20) | Full | Last 4 digits (`****1234`) | Hidden |
| Correction `old_value` / `proposed_value` on a sensitive field | Full | Masked as above | Not visible |
| All other fields | Full | Full | Full |

Masking happens on the server before the response is built; the dashboard never receives the precise value.
**Exports** (section 5j) always contain the masked form (2 decimals, `****1234`), whatever the role.
Serial numbers, access information and landlord details are in addition stored **encrypted** (Section 5e), so the database itself never holds them in clear text.

### 4.4 Denials

- **Missing permission:** HTTP **403** `{"detail": "Not allowed"}`, and an `access_denied` security event with user, role, permission and route (no request values).
- **Record the user may not see** (for example another Analyst's correction): HTTP **404**, the same answer as for a record that does not exist, so IDs cannot be probed (BOLA, API1:2023).
- **No or bad token:** HTTP **401** (already built).

### 4.5 How it is enforced in code (built 28 Sep)

1. The matrix lives in one file (`backend/app/permissions.py`) as data. A test reads the table in section 4.1 of this document and fails if it differs from the code.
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
| Sites | `GET /sites` (filters: region, status; 100 per page), `GET /sites/{site_id}`: published records only, coordinates masked by role, every record checked against its seal (`integrity`) | `sites:read` (+ `sites:read_sensitive` for precise values) | Built |
| Sites | `GET /sites/{site_id}/equipment`: published equipment of a site; serial numbers decrypted on the server, then full (Engineer), `****1234` (Admin, Analyst, Auditor) or hidden (Intern); integrity status per record | `sites:read` (+ `sites:read_sensitive` for full serials) | Built |
| Sites | `GET /sites/{site_id}/network`: the published site's sectors with their cells and its transmission links, each checked against its seal (DC-38) | `sites:read` | Built (26 Oct) |
| Sites | `GET /sites/{site_id}/history`: issues found on the site and its sectors, cells, equipment and links in every check, their corrections (an Analyst's own only) and the site's anomaly findings, newest first, 100 of each; each part only for a role holding `validation:read`, `corrections:read` or `anomalies:read`, otherwise null; messages only, no record values (DC-38) | `sites:read` | Built (26 Oct) |
| Datasets | `POST /datasets/upload` (six CSV files under any `.csv` names, each recognised by its first row, the exact columns of one table; 100 MB in total, all-or-nothing; DC-35) | `datasets:upload` | Built |
| Datasets | `GET /datasets`, `GET /datasets/{batch_id}` | `validation:read` | Built |
| Sheets | `POST /sheets/check` (one .xlsx or .csv, any name and layout, at most 20 MB; 415 wrong type or macros, 413 too large, 422 unreadable or too much work): counts by severity, rules run and skipped, first 1,000 problems with their Excel row; nothing stored (DC-24) | `datasets:upload` | Built (13 Oct) |
| Validation | `POST /validation/runs` | `validation:run` | Built |
| Validation | `GET /validation/runs`, `GET /validation/runs/{id}`, `GET /validation/issues` (filters: rule, severity, table; 100 per page) | `validation:read` | Built |
| Validation | `GET /validation/issues/{id}`: one issue in full: its rule (and whether it blocks publication), the record as uploaded and as it is in `core` now (both masked for the role; the `core` record checked against its seal), how many records have that ID in the upload, the other issues on that record in the run, and its corrections (an Analyst's own only) (DC-36) | `validation:read` | Built (26 Oct) |
| Validation | `GET /validation/runs/{id}/quality`: the run's score out of 100 and grade, one part per quality dimension (records with no issue of that kind), clean records by table, issues and clean sites by region, and the score of up to 11 earlier runs; counts only (DC-37) | `validation:read` | Built (26 Oct) |
| Validation | `POST /validation/quick-check` `{batch_id}`: with the approved corrections applied, only the rules that block publication run and the quality gate answers how many records would be published and held back, by table and reason, and how long it took; nothing stored, logged (`quick_check`) (DC-39) | `validation:run` | Built (26 Oct) |
| Corrections | `POST /corrections` (actions: update, exclude, rename; source and justification required) | `corrections:propose` (sensitive fields: Engineer only) | Built |
| Corrections | `GET /corrections`, `GET /corrections/{id}` | `corrections:read` (Analyst: own only; others get 404) | Built |
| Corrections | `POST /corrections/{id}/approve`, `POST /corrections/{id}/reject` (note required) | `corrections:approve` (never own) | Built |
| Publication | `POST /publications` (`{"run_id": …}`: a reviewed corrected run; once per run; refused if anything changed since) | `core:publish` | Built |
| Publication | `GET /publications`, `GET /publications/{id}`, `GET /publications/{id}/held-back` (filters: table, reason; 100 per page) | `validation:read` | Built |
| Integrity | `POST /integrity/verify` (checks every trusted record against its seal) | `integrity:verify` | Built |
| Integrity | `GET /integrity/checks`, `GET /integrity/alerts` (filters: check, kind, table; 100 per page) | `integrity:read_alerts` | Built |
| Audit | `GET /audit/events` (filters: event type, user, severity, period `since`/`until` (ISO 8601 only: a bare number, which would be read as a Unix time, is refused), words the message `contains` (a fixed character set; `%` and `_` are literal); 100 per page) | `audit:read` | Built (filters added 26 Oct, DC-41) |
| Audit | `GET /audit/summary?days=` (1 to 90): events, warnings and users of the period, by severity, by event type and by Bahrain day (DC-41) | `audit:read` | Built (26 Oct) |
| Audit | `GET /audit/events/{id}`: one event with its key, its hash and the previous one's, and `link`: *intact*, *broken* (its seal recomputed, or its link to the event before, does not match) or *unknown_key* (DC-41) | `audit:read` | Built (26 Oct) |
| Audit | `POST /audit/verify-chain` (checks every event and anchor; anchors the head when intact) | `audit:verify_chain` | Built |
| Security | `GET /security/events` (warnings and errors only) | `security_events:read` | Built |
| Security | `POST /security/analyse` (read the whole audit log, store new findings), `GET /security/findings` (filters: status, detector, subject), `GET /security/risk` (users ranked by risk) | `security_events:read` | Built |
| Security | `POST /security/findings/{id}/triage` (confirmed, false positive or open; note required; never about yourself) | `security_findings:triage` | Built |
| Anomalies | `POST /anomalies/runs` (`{"batch_id": …}`: compare an upload, with its approved corrections, with `core`), `POST /anomalies/{id}/triage` (confirmed, false positive or open; note required) | `anomalies:run` | Built |
| Anomalies | `GET /anomalies/runs`, `GET /anomalies/runs/{id}`, `GET /anomalies` (filters: detector, status, site; 100 per page), `GET /risk/scores` (sites ranked by risk; false positives excluded) | `anomalies:read`, `risk:read` | Built |
| Exports | `GET /exports/sites` (filters: region, status), `GET /exports/equipment` (region), `GET /exports/validation-issues?run_id=` (severity), `GET /exports/anomalies?run_id=`: CSV files, always masked, formula text neutralised, at most 50,000 rows (400 above that), logged | `data:export` + the read permission of the data (`sites:read`, `validation:read` or `anomalies:read`) | Built (5 Oct) |
| Dashboard | No endpoints of its own (DC-18): the pages at `/dashboard/` read the endpoints above with the user's token. `dashboard:quality` offers the Data quality page, `dashboard:security` the Security page; the anomaly page needs `anomalies:read`, and the Check a sheet page `datasets:upload` | Those of the endpoints it reads | Built (5 Oct) |
| Admin | `GET /admin/users`, `POST /admin/users`, `POST /admin/users/{id}/disable`, `/enable`, `/unlock`, `/reset-password` (random temporary password shown once with its expiry; ends the user's sessions). Passwords set here are temporary (DC-7) | `users:manage` (never on own account for disable and reset) | Built |
| Admin | `PATCH /admin/users/{id}/role` | `users:change_role` (not own) | Built |

**Common rules for every endpoint:** every possible error answer (401, 403, 404, 409, 422, 429) is documented in `/docs`; JSON only; request bodies validated by Pydantic schemas (types, lengths, patterns, allowed values); unknown fields rejected; invalid input answered with `{"detail": "Invalid request", "fields": [...]}` and never echoed; list endpoints paginated (maximum 100 items per page); errors never include stack traces; all timestamps UTC (ISO 8601).

---

## 5a. Validation rule engine (built 29 Sep)

| Part | Where | Notes |
|---|---|---|
| Rule catalogue | `backend/quality/rule_catalogue.yaml` | VR-01 to VR-10 with severity, ISO/IEC 25012 dimension, settings and a suggested action; version 1.0 |
| Engine | `backend/quality/engine.py` | 10 built-in checks; works on CSV files and database rows alike; refuses an invalid catalogue |
| Evaluation | `backend/quality/evaluate.py` | Recall and precision per rule against the generator's answer key (EM-03) |
| Command | `python -m quality.validate --data data` | Writes `validation_report.md` and `.json` |

First result (seed 42, 1,000 sites): **361 of 361** injected errors found, **0** false alarms, 381 issues in total (the 331 baseline issues plus 50 incomplete records). **Since 5 Oct (catalogue 1.2, DC-20):** 14 rules and 12 checks; with the new site details the same dataset holds 361 + 100 injected errors and all **461** are found with **0** false alarms (VR-01 to VR-10 still give exactly the 381 issues above). Validating 10,000 sites (166,213 records) takes under one second (NFR-01 target: 2 minutes). Upload through the API and storage of runs and issues in the database were added the same day: a run of the 16,500-row dataset through the API gives the same 381 issues.

## 5b. Publication to `core` (built 1 Oct)

An engineer reviews a corrected validation run, then publishes it. Each rule in the catalogue (version 1.1) must say whether it blocks publication; a catalogue where a rule does not say so is refused.

| Blocks publication | Rules | Reason |
|---|---|---|
| Yes | VR-01 mandatory fields, VR-02 coordinates, VR-03 allowed values, VR-04 technology/controller, VR-06 missing parent, VR-07 duplicate site, VR-08 naming | The record is wrong or ambiguous, and most of these would also be refused by the `core` constraints |
| No (published with a warning) | VR-05 sector count, VR-09 status conflict, VR-10 not reviewed recently | The record itself is valid; the warning stays visible in the issues list |

A record is also held back if its ID appears twice in the batch (`duplicate-id`), if a value does not fit the `core` column (`core:<field>`), or if its parent is held back (`parent:<table>`), so nothing is ever orphaned. The database constraints remain the final safety net: the whole publication runs in one transaction, and if the database refuses anything, nothing is published. `core` never deletes records; a record that is held back keeps its previously published version.

**First result** (16,500-row dataset, one approved correction): 14,940 records published and 1,559 held back in 0.85 s on PostgreSQL. Completeness of mandatory fields 99.92% → 100% (EM-01); probable duplicate sites 20 → 0 (EM-02); issues 381 → 379 after the correction, and only 60 non-blocking warnings remain in the published data (EM-03). No record was stopped by the `core` checks alone, which shows that the rules and the database constraints agree.

## 5c. Integrity seals (built 1 Oct)

Every record that publication writes into `core` gets a seal: **HMAC-SHA256** over a canonical form of the record (table, ID, every business column and the publication that wrote it; JSON with sorted keys, decimals to 6 places, ISO dates). The key (`RECORD_HMAC_KEY`, at least 32 characters, different from `JWT_SECRET`) is given only to the API; the database stores seals but never the key. Seals are written in the publication transaction, from the values the database actually stored.

A check (`POST /integrity/verify`, Admin or Auditor) recomputes every seal and compares it with the latest stored one, using a constant-time comparison. Each record is **verified**, **mismatch** (changed after sealing), **unsealed** (added outside publication), **missing** (deleted outside the API) or **unknown_key** (sealed with a key this API does not hold). Problems are stored as alerts that name the record but never its values, and logged. `GET /sites` performs the same check on every record it returns and shows the result in an `integrity` field.

**First result** (PostgreSQL, 14,940 published records): sealing adds about 1.2 s to a publication; a full check takes 0.33 s. A change made directly in the database by the superuser was reported by the next check and on the next read of that site, and the superuser's attempt to delete the seal to hide it was refused by the trigger.

**Limit:** whoever holds the key can make valid seals. The key is therefore separate from every other secret, given only to the API, and moves to a Docker secret in week 5; hardware-backed key storage is recommended for production (threat model, residual risk).

## 5d. Tamper-evident audit log (built 1 Oct)

Every line of the security log (`ran_security`: logins, lockouts, refused requests, separation-of-duties violations, uploads, validation runs, corrections, publications, integrity checks and alerts) is also written to `audit.audit_event`. Nothing has to remember to call it: a logging handler copies each event, so a new event type is captured automatically. Each event stores the hash of the event before it:

`event_hash = HMAC-SHA256(AUDIT_CHAIN_KEY, prev_hash | time | severity | type | user | message)`

| Attack | What the check reports |
|---|---|
| An event is edited | `hash_mismatch` at that event |
| An event is deleted or moved | `link_broken` at the next event |
| Events are deleted and every later hash is recomputed | `hash_mismatch`: the attacker does not hold the key |
| The newest events are cut off (the rest of the chain stays consistent) | `truncated`: an anchor refers to an event that no longer exists |
| The anchor table in the database is cleared as well | Still `truncated`: the anchors are also in a file on a separate volume (`/anchors`) that the database container cannot reach |
| A line of the anchor file cannot be read (for example zero bytes left by a power cut) | `anchor_file_damaged` with the line number (`anchor_file_line`); the events themselves are still checked first. Each anchor is forced to disk (`fsync`) when written (F-13) |

`POST /audit/verify-chain` (Admin, Auditor) walks the whole chain and every anchor; if everything is intact it anchors the current head. The tables are append-only (privileges and a trigger). If the audit database cannot be reached, the request still completes, the event stays in the container log, and an `audit_write_failed` error is logged.

**First result** (PostgreSQL): the database superuser's attempt to edit an event was refused by the trigger; after the superuser disabled the trigger and edited the event anyway, the next check reported `hash_mismatch` at exactly that event.

**Limit:** in the lab the anchor file is on the same host. In production the anchors should go to a separate system or write-once storage. (Regular anchoring is done: the scheduled job anchors the chain every hour, Section 5f.)

## 5e. Encryption at rest (built 4 Oct)

Serial numbers are encrypted by the API before they are written and decrypted after they are read, so the
database only ever holds ciphertext (SR-09, T-20):

| Where | Bound to (authenticated data) |
|---|---|
| Raw upload, `staging.equipment` | `staging`, batch, table, field, equipment ID |
| Correction request, `old_value` and `proposed_value` | `correction`, batch, table, field, record ID, `old` or `proposed` |
| Trusted record, `core.equipment` | `core`, table, field, equipment ID |

Stored form: `enc:v1:<key id>:<base64(nonce, ciphertext, tag)>`. AES-256-GCM with a new random 96-bit nonce for each
value; the key is derived from `DATA_ENCRYPTION_KEY` with HKDF-SHA256. Because each value is bound to its place, a
ciphertext copied to another record or an old and a proposed value swapped cannot be decrypted; clear text is never
accepted where a ciphertext belongs. A trusted record with such a value shows `mismatch`; a dataset or correction with
one is refused (409) and logged as `encrypted_value_rejected`.

**First result** (PostgreSQL, 4 Oct): migration `0010` encrypted the 11,004 raw, 5,052 trusted and 1 correction
serial numbers already stored. The integrity check gave exactly the same result before and after (14,939 verified,
1 mismatch left from an earlier tamper test), so no seal was broken. The superuser's attempt to write a clear serial
number was refused by the CHECK constraint; a ciphertext copied to another record showed `mismatch` and
`(unreadable)`; a swapped pair in a raw upload stopped the validation run with 409. Publishing 14,940 records,
including encryption and sealing, took 1.7 s.

**Limit:** whoever holds `DATA_ENCRYPTION_KEY` and database access can read the serial numbers, so the key stays a
Docker secret outside the database, and the `secrets` folder is backed up offline (losing the key makes the values
unreadable, risk R-S14). In production a key management service would hold the key.

## 5f. Scheduled jobs (built 4 Oct)

| Job | Every (default) | What it does |
|---|---|---|
| `revoked_token_cleanup` | 60 min | Deletes revocations of tokens that expired more than 5 minutes ago (F-08). The database refuses to delete, change or truncate the entry of a token that is still valid, for every account |
| `integrity_check` | 60 min | The same check as `POST /integrity/verify`, recorded with `started_by = system:jobs`; alerts appear in `GET /integrity/alerts` and `GET /security/events` |
| `audit_chain_anchor` | 60 min | Verifies the whole chain and anchors its head (database and `anchors` volume); a broken chain is logged as an ERROR and never anchored |

Every job runs once at start-up and then at its interval; a failing job is logged (`job_failed`, details only in the
container log) and does not stop the others. The loop touches a heartbeat file every 30 s and Docker marks the
container unhealthy (and restarts it) if the loop stops. `docker compose stop` ends it cleanly (`jobs_stopped`).

**First result** (PostgreSQL, 4 Oct, check interval set to 1 minute): at start-up the job removed 3 expired revocations
and kept the valid one (which the superuser could not delete either); a site changed directly in the database 49
seconds later was reported by the next scheduled check (`mismatch`, `detected_by = system:jobs`). A check of 14,940
records took 0.4 s.

## 5g. Anomaly detection (built 4 Oct)

Validation rules find records that are wrong. The detectors find records that are valid but suspicious when an
upload is compared with the trusted data in `core`:

| ID | Detector | Finds | Score |
|---|---|---|---|
| AN-01 | Site moved | Coordinates more than 200 m from the trusted position (a mast does not move) | 80 |
| AN-02 | Status went backwards | Decommissioned → Active or Planned, Active → Planned | 70 |
| AN-03 | Serial number on two units | The same serial on two pieces of equipment (checked on decrypted values in memory, because the database cannot check uniqueness of encrypted values) | 90 |
| AN-04 | Record older than the trusted version | `last_updated` earlier than in `core`: an old export loaded again (replay) | 60 |
| AN-05 | Site missing from the upload | A trusted site absent from a full export (an upload holding at least 90% of the trusted sites; 50% until 29 Oct, DC-45) | 70 |
| AN-06 | Capacity jump | Link capacity changed tenfold or more | 40 |
| AN-07 | Sectors pointing the same way | Two sectors of one site less than 20° apart | 30 |
| AN-08 | Mass change | More than 10% of the trusted sites changed key fields in one upload (one finding about the upload) | 90 |

A site's risk is the sum of the scores of its open and confirmed findings, at most 100: **High** from 70, **Medium**
from 40. Findings never contain coordinates or serial numbers, so every role allowed to read them can see them.

**Evaluation.** `python -m data_generator.drift` makes "next month's export" from the published one: 82 suspicious
changes (X1–X7) and 121 normal changes that must not be flagged (survey corrections under 200 m, go-lives, routine
updates, capacity upgrades, re-aiming by a few degrees), with an answer key; `--mass-change` makes a bulk
decommissioning instead. `python -m quality.anomaly_eval` scores the detectors.

| Result (seed-42 data, 1,000 sites) | Value |
|---|---|
| Injected anomalies found (recall) | 82 / 82 (100%) |
| Findings that were real (precision) | 82 / 82 (100%) |
| Normal changes flagged by mistake | 0 / 121 |
| Bulk decommissioning of 15% of sites | Found by AN-08 only |

**First result** (PostgreSQL, 4 Oct): the run through the API compared 16,367 uploaded records with `core` in 0.44 s
and returned exactly the 82 findings of the answer key (52 sites High, 20 Medium, 10 Low). Marking a finding as a false
positive lowered its site's risk at once; the Auditor could read but not triage; every run and triage decision is in
the audit chain.

**Limit:** the injected anomalies were designed together with the detectors, so the perfect scores show that each
detector does what it specifies, not how it would perform on real Batelco data. The thresholds (200 m, tenfold, 20°,
10%) are starting points to be tuned with the mentor; that is why they live in the catalogue, not in the code.

## 5h. Behaviour analysis and user risk (built 5 Oct)

| ID | Detector | Pattern in the audit log | Score |
|---|---|---|---|
| SB-01 | Failed sign-in burst | 5 failed sign-ins for one account within 15 minutes | 40 |
| SB-02 | Password spraying | Failed sign-ins on 5 different accounts within 10 minutes | 60 |
| SB-03 | Repeated lockouts | One account locked twice within 24 hours | 50 |
| SB-04 | Permission probing | 5 refused requests by one user within 10 minutes | 50 |
| SB-05 | Separation-of-duties attempt | Any refused attempt, for example approving one's own correction | 60 |
| SB-06 | Mutual approvals | Two people approving 5 or more of each other's corrections within 24 hours | 40 |
| SB-07 | Sensitive action out of hours | Approval, publication, admin action, triage or export outside 06:00–22:00 Bahrain time | 20 |
| SB-08 | Findings dismissed in bulk | 10 anomaly findings marked false positive within 10 minutes | 50 |
| SB-09 | Integrity or audit alarm | Integrity alert, broken audit chain or rejected encrypted value (one finding per problem) | 80 |
| SB-10 | Bulk data export | 5 exports by one person within 30 minutes (added 5 Oct with the exports, rules version 1.1) | 40 |
| SB-11 | Network alert (Suricata) | Each group of Suricata alerts imported into the audit log (`ids_alert`, written only by `system:ids`); one finding about the system per group (added 25 Oct, rules version 1.2, DC-29) | 50 |

The analysis reads the whole log from the start, so it is deterministic: a finding's fingerprint is its detector,
its subject and the event that completed the pattern, and running it again adds nothing. The system's own account
(`system:jobs`) is never a suspect. Findings with a score of 60 or more are logged as warnings, so they appear in the
security events. A user's risk is the sum of the scores of their open and confirmed findings of the last 30 days, at
most 100. An Isolation Forest was measured beside these rules (DC-31): it is not a detector of the running system.

**Evaluation** (`tests/test_behaviour.py`): a simulated month of normal work for six people (daily sign-ins with
occasional typos, a few refused requests, approvals between three engineers, daily publications in office hours)
raised **no finding**; a failed sign-in burst, a probing session and a night-time role change mixed into it were
each found.

**First result** (PostgreSQL, 5 Oct): five wrong passwords, five refused publications by an analyst and an attempt to
approve one's own correction, made through the API, were all found by one analysis (0.03 s for 86 events), together
with the integrity alarms of earlier tamper tests; a second run added nothing; an engineer could not read user
risk; the Auditor's triage was logged.

## 5i. Dashboard (built 5 Oct)

A Streamlit application (`frontend/dashboard/`) in its own container, served by Nginx at
`https://127.0.0.1:8443/dashboard/`. It is a client of the API like `/docs` or a script: sign-in goes to
`POST /auth/login` (same lockout, rate limit and logging), and every page calls the API with the signed-in user's
token.

| Page | Offered with | What it shows (each from the API endpoint that already enforces it) |
|---|---|---|
| Data quality | `dashboard:quality` (all roles) | Published sites by region and status (`GET /sites`); with `validation:read`: the latest publication's before/after figures and the latest validation runs |
| Anomalies and site risk | `anomalies:read` (Engineer, Analyst, Auditor) | One anomaly run: findings by detector, the sites with the highest risk (`risk:read`), the findings; triage form with `anomalies:run` |
| Security | `dashboard:security` (Admin, Auditor) | User risk, behaviour findings by detector and status, integrity checks (`integrity:read_alerts`), recent warnings; analyse button; triage form for the Auditor only (`security_findings:triage`); chain verification (`audit:verify_chain`) |
| Check a sheet | `datasets:upload` (Engineer, Analyst) | One sheet uploaded (at most 20 MB, held in memory) and passed unopened to `POST /sheets/check`; counts by severity, problems per rule, rules run and skipped, problems with a severity filter; the result is dropped when the file is removed (DC-24) |

Security rules of the dashboard:

* **No secrets and no database.** The container gets no Docker secret, no volume and no port, and is only on the
  `edge` network, so it cannot reach PostgreSQL. It runs as a non-root user (uid 10002).
* **The API decides.** Pages are offered by permission only so that nobody sees an empty page; a hidden page is never
  the protection. If a page asks for something the role may not read, the API answers 403 and the page says so.
* **The token stays on the server.** It is never in a cookie or in the browser's storage. The browser holds only
  Nginx's random identifier (HttpOnly), which the dashboard links to the token so that a refresh keeps the
  sign-in for as long as the API accepts the token (DC-44); *Sign out* forgets the browser and revokes the token. A temporary password must be changed in the dashboard before any page opens.
* **Nothing is shared between users.** No Streamlit cache (`st.cache_data`, `st.cache_resource`) is used, so one
  person's answers can never be served to another.
* **No markup from data.** Everything is shown with metrics, tables and charts, never raw HTML, so a site name,
  note or message cannot inject a script. Text that a spreadsheet would run as a formula is shown with a leading
  apostrophe. The table downloads of Streamlit are switched off: files come only from the API's exports
  (section 5j), through a *Prepare* button that asks the API and a *Download* button that offers the file once.
* **Strict content policy.** Scripts only from the dashboard itself plus one inline line of Streamlit pinned by its
  SHA-256 hash; no `unsafe-inline` or `unsafe-eval` for scripts, no outside fonts or icons, no framing, no plug-ins.
  Inline styles are allowed because Streamlit's components need them (styles cannot run code). Streamlit's XSRF
  protection is on, error details and usage statistics are off.
* **Each person still counts separately.** Nginx overwrites `X-Forwarded-For` with the browser's address; the
  dashboard passes that address to the API, so the per-client login limit and the security log see the person,
  not the dashboard.
* **Readable charts.** One colour for a single series; risk levels in fixed status colours (High red, Medium amber,
  Low green), always with the level written beside the bar; all times in Bahrain time.

**First result** (5 Oct, through Nginx with the real content policy, in a browser): the Auditor saw three pages, an
Engineer two (quality and anomalies), the Admin two (quality and security) and an Intern one; a temporary password had to be
changed first and the change was logged; signing out revoked the token; the browser reported no blocked script.

## 5j. Safe CSV exports (built 5 Oct)

| Export | Columns | Needs |
|---|---|---|
| `GET /exports/sites` | Published sites; latitude and longitude to 2 decimals; `integrity` (verified, mismatch, unsealed, unknown key) | `data:export` + `sites:read` |
| `GET /exports/equipment` | Published equipment; serial number as `****1234`; `integrity` | `data:export` + `sites:read` |
| `GET /exports/validation-issues?run_id=` | Every issue of one validation run (rule, severity, table, record, field, message, action) | `data:export` + `validation:read` |
| `GET /exports/anomalies?run_id=` | Every finding of one anomaly run, highest score first, with triage decision, reviewer, time (UTC) and note | `data:export` + `anomalies:read` |

Rules for every file:

* **Always masked**, whatever the role (DC-19). Messages of issues and findings never contained precise
  coordinates or serial numbers in the first place.
* **No formula runs** (CSV injection, OWASP): a text value that starts with `=`, `+`, `-` or `@` (also after spaces,
  or in the full-width form) or with a tab or line break gets a leading apostrophe; numbers stay numbers; commas,
  quotes and line breaks inside a value are escaped by Python's `csv` module. The dashboard shows text with the same
  rule, so the screen and the file agree.
* **Integrity travels with the data:** each trusted record is checked against its seal while the file is made, and a
  changed record is marked `mismatch` in the file and logged as on any other read.
* **Bounded and plain:** at most 50,000 rows (otherwise 400, "use a filter"); UTF-8 with a byte-order mark so Excel
  reads it correctly; a fixed file name such as `sites_2026-10-05.csv` (no user text in any header); `no-store`.
* **Logged, never the data:** `data_exported export=sites rows=920 region=all status=all username=…` goes into the
  hash-chained audit log; SB-10 and SB-07 read it.

**First result** (5 Oct, through Nginx): an engineer's exports had 920 sites with coordinates to 2 decimals although
the same engineer reads 6 decimals through the API, 5,052 units with `****` serial numbers, 381 issues and 82
findings; a fifth export within a minute raised SB-10 for that engineer; the Intern and the Admin were refused
(403); from the dashboard, *Prepare* and *Download* gave the same files in a browser with no blocked script.

## 5k. Evaluation report (built 5 Oct, completed 13 Oct)

`python -m tools.evaluate` measures every evaluation metric of the proposal in one run and writes
`reports/evaluation.md`; the copy kept in `docs/evaluation.md` is the latest full run. The report starts with
EM-01 to EM-11 against their targets and ends with the measured answer to each research question (RQ1 to RQ5).
The figures are measured by the project's own code on synthetic data with fixed seeds, never typed by hand, and
`tests/test_evaluation.py` fails if any of them changes. EM-06 is measured by running the whole workflow through
the API in-process; EM-11 comes from a session with RAN engineers (`docs/uat_plan.md`, ratings in
`docs/uat_results.csv`, participants as P1, P2).

| Metric | What is measured | Result (full run on the laptop, 13 Oct) |
|---|---|---|
| EM-01 to EM-03 Data quality | Completeness, probable duplicates, issues in the raw upload and in what the publication gate lets into `core`; rules against the answer key | 99.92% → 100%; 20 → 0 duplicates; 301 → 0 blocking issues; 461 of 461 injected errors found, 0 false alarms; 14 of 14 rules tested |
| EM-04 Integrity | Changes made directly in the database found by the seal check | 60 of 60 (40 changed, 10 deleted, 10 planted); 0 untouched records flagged |
| EM-05 Audit chain | Edited, deleted, truncated and re-keyed chains | 4 of 4 detected |
| EM-06 Auditability | Sensitive actions of the whole workflow through the API logged with every field | 19 of 19; chain intact; no password in the log |
| EM-07 Access control | Whole suite; role × endpoint matrix; injection payloads | 323 passed, 5 skipped, 0 failed; 125 of 125 unauthorised requests refused, 0 of 110 wrongly refused; 1,260 injection requests with no server error and no data |
| EM-08 Security scans | Bandit, pip-audit, hardening, gitleaks (ZAP runs separately) | All PASS: Bandit 9,310 lines, 0 unreviewed findings (25 reviewed); pip-audit 0 known vulnerabilities; 6 of 6 containers hardened; gitleaks 80 commits, no secret. ZAP (TC-12): 0 medium or high alerts |
| EM-09 Anomaly detection | Data anomalies and attacks in user activity | Data: 82 of 82, precision and recall 100%, 0 of 121 normal changes flagged; activity: 4 of 4, 0 false alarms; ML not built |
| EM-10 Performance | p95 of the main API reads; validating 10,000 sites (166,094 records) | Slowest read p95 30 ms (target 500 ms); 0.3 s (target 2 minutes) |
| EM-11 Usability | RAN engineers rate the findings clear and actionable | Pending: session planned (`docs/uat_plan.md`) |

## 6. Test plan

### 6.1 Test levels

| Level | What | Tool | Where |
|---|---|---|---|
| Unit | Validation rules, password policy, token handling, canonical serialisation, HMAC, chain hashing, risk formula | pytest | `tests/` |
| Integration | Upload → validate → correct → seal → audit, end to end | pytest + HTTPX, PostgreSQL | `tests/`, Docker lab |
| Access control | Every role × every endpoint, own and foreign records | pytest (generated from the matrix) | `tests/test_rbac.py` (W4) |
| Database privileges | What `ran_app` can and cannot do | `python -m app.db_checks` | Docker lab |
| Security abuse cases | TC-01 to TC-20 below | pytest, SQL scripts | `tests/`, Docker lab |
| Static and dependency scans | Code patterns, known vulnerable packages, secrets in Git | Bandit, pip-audit, gitleaks (`python -m tools.security_scan`) | Built 5 Oct |
| Dynamic scan | Payloads in every parameter of every read endpoint, signed in; active scan of the read endpoints through Nginx | `tests/test_injection.py`; OWASP ZAP API scan (`python -m tools.security_scan --zap`) | Built 5 Oct |
| Anomaly evaluation | Precision, recall, F1 on labelled data, and false alarms on normal changes | `backend/quality/anomaly_eval.py` with the answer key from `backend/data_generator/drift.py` | Built |
| Performance | Validation of 10,000 sites (166,094 records) | `python -m tools.evaluate` | Built 5 Oct: 0.26 s |
| User acceptance | Usefulness and clarity of findings for RAN engineers | Feedback form | W8 |

### 6.2 Security test cases

| ID | Test | Expected | Status (5 Oct) |
|---|---|---|---|
| TC-01 | Five failed logins for one account | Account locked; event logged | ✅ `test_account_locks_after_five_failed_attempts` (security event table W5) |
| TC-02 | Missing or expired token | 401, no data | ✅ `test_request_without_token_is_rejected`, `test_expired_token_is_rejected` |
| TC-03 | Token with edited role claim, `alg: none`, or another key | 401; event logged | ✅ 3 tests |
| TC-04 | Data Analyst approves a correction or calls an admin endpoint | 403; denial logged | ✅ `test_every_role_against_every_protected_route` (all endpoints, all roles) |
| TC-05 | Analyst opens another user's correction by ID (BOLA) | 404; no data | ✅ `test_analyst_sees_only_own_requests` |
| TC-06 | Intern requests a data-management endpoint or sensitive fields | 403, or fields masked | ✅ 403 on every data-management endpoint (`test_every_role_against_every_protected_route`); coordinates masked (`test_published_coordinates_are_masked_by_role`) |
| TC-07 | Record changed directly in the database | Mismatch detected; integrity alert | ✅ `test_direct_database_change_is_detected`, `test_a_forged_seal_without_the_key_does_not_help`, `test_records_added_or_removed_outside_publication_are_detected`; live check on PostgreSQL |
| TC-08 | Audit event altered or deleted with elevated rights | Chain verification reports the exact break; anchor mismatch | ✅ `tests/test_audit.py` (edited, deleted, rebuilt without the key, tail cut off, anchor table cleared); live check on PostgreSQL with the trigger disabled by the superuser |
| TC-09 | `ran_app` tries UPDATE or DELETE on an audit table | Permission denied | ✅ `db_checks` (UPDATE, DELETE and TRUNCATE on `audit` refused); the trigger also refuses them for the database superuser (live check) |
| TC-10 | Oversized, wrong-type or malformed upload | Rejected with a generic error | ✅ loader (5 tests) and upload endpoint (9 tests incl. 413 before reading the body) |
| TC-11 | Formula payload in an uploaded cell, later exported | Neutralised in export | ✅ `test_formula_text_from_an_upload_is_neutralised_in_the_export` (site names uploaded, published and exported), triage notes too |
| TC-12 | SQL-injection payloads in search and filter parameters | Treated as data; no leakage | ✅ `tests/test_injection.py`: 18 payloads in all 70 parameters of every read endpoint (1,260 requests) as an allowed role: no 5xx, no echo, nothing matched, database and audit chain unchanged; same run live on PostgreSQL; sign-in and stored free text too. Found and fixed F-12. OWASP ZAP API scan on the laptop (5 Oct, signed in as an engineer): 21 read endpoints attacked, 0 medium or high alerts, 1 low (the CSV exports, by design) and 2 informational (4,780 attack requests refused with 4xx; a cache-control note) |
| TC-13 | Burst of login requests above the limit | 429; event logged | ✅ `test_login_is_rate_limited_per_client`, `test_spraying_many_usernames_is_also_limited` |
| TC-14 | Data Analyst retrieves a site | Coordinates and serials masked | ✅ `test_published_coordinates_are_masked_by_role` (sites), `test_published_serials_are_encrypted_and_shown_by_role` (equipment: Engineer full, Analyst `****1234`, Intern hidden), `test_sensitive_fields_are_engineer_only_and_masked` and `test_serial_number_corrections_are_encrypted_masked_and_cannot_be_swapped` (corrections) |
| TC-15 | Admin changes a role, then tries to delete the log entry | Change logged as high-risk; deletion impossible | ✅ role change logged as a warning in the chained audit log and own role blocked (`test_role_change_applies_at_once_and_is_logged`, `test_admin_cannot_change_own_role_or_disable_self`); no endpoint deletes audit events, `ran_app` cannot (`db_checks`) and the trigger refuses it even for the superuser (TC-09) |
| **TC-16** | Invalid input submitted | 422 with field names only; no values or rules echoed | ✅ `test_invalid_input_is_not_echoed_back` |
| **TC-17** | API tries to use administrator credentials | Refused; `db_checks` confirms the password is absent | ✅ `test_hardening.py`, `db_checks` 13/13 |
| **TC-18** | User signs in with a temporary password and calls a normal endpoint; later tries it after it expired | 403 "Password change required" until changed, denial logged; expired password refused with the generic 401 | ✅ `test_temporary_password_only_lets_the_user_change_it`, `test_expired_temporary_password_no_longer_signs_in` |
| **TC-19** | Publish a batch that contains records with blocking issues, duplicate IDs or invalid values; make the database refuse one record | Those records and everything that depends on them are held back with reasons; nothing orphaned; a database refusal publishes nothing | ✅ `test_blocked_records_and_their_children_are_held_back`, `test_gate_reasons`, `test_a_database_refusal_publishes_nothing`; `db_checks`: invalid site refused by `core` |
| **TC-20** | Publish a raw run, a run reviewed before more corrections were approved or the rules changed, or the same run twice | 422 or 409; refusal logged | ✅ `test_only_a_reviewed_up_to_date_run_can_be_published` |
| **TC-21** | Read serial numbers straight from the database; write one in clear text; copy a ciphertext to another record or swap a correction's old and proposed value | Only ciphertext is stored; clear text refused by the database; moved or swapped values detected (`mismatch`, 409) and logged | ✅ `tests/test_encryption.py` (12 tests); `db_checks` 36/36; live check on PostgreSQL |
| **TC-22** | Change a trusted record directly in the database and let nobody start a check; break the audit chain; try to remove the revocation of a token that is still valid | Found by the next scheduled check (`system:jobs`) and listed in the security events; broken chain logged as ERROR and not anchored; removal refused by the database, also for the superuser | ✅ `tests/test_jobs.py` (10 tests); `db_checks` 39/39; live check on PostgreSQL |
| **TC-23** | Upload next month's export with suspicious and normal changes; triage a finding as a false positive; try to rewrite or delete a finding | Every injected anomaly found, no normal change flagged; the site's risk drops after triage, which is logged; rewriting or deleting a finding is refused by the database | ✅ `tests/test_anomalies.py` (17 tests); `db_checks` 42/42; live check on PostgreSQL |
| **TC-24** | Fail five sign-ins, probe forbidden endpoints, try to approve one's own correction; run the analysis twice; triage a finding as Admin, as the Auditor, and as the Auditor about themselves | Each pattern becomes one finding with the right subject; the second run adds nothing; only the Auditor may triage, never a finding about themselves (403, logged; database refuses too); user risk hidden from engineers | ✅ `tests/test_behaviour.py` (13 tests); `db_checks` 45/45; live check on PostgreSQL |
| **TC-25** | Sign in to the dashboard as each role; read another role's page through the API with the dashboard's client; reuse the token after *Sign out*; put formula text in the data; load the page with the browser's script checks | Each role is offered only its pages and the API refuses the rest (403); the old token is refused (401); formula text shown neutralised; no script outside the policy runs, nothing is cached across users, the container holds no secret | ✅ `tests/test_dashboard.py` (15 tests); live check in a browser through Nginx |
| **TC-26** | Export sites and equipment as an engineer; export as an Intern and an Admin; export a record changed in the database; ask for more rows than the limit; export five times in a few minutes | Coordinates to 2 decimals and serials `****1234` even for the engineer; 403 for Intern and Admin; the changed record marked `mismatch` and logged; 400 asking for a filter; each export logged without data, and SB-10 raised | ✅ `tests/test_exports.py` (16 tests), SB-10 in `tests/test_behaviour.py`; live check through Nginx and in the dashboard |
| **TC-27** | Run `python -m tools.security_scan` on the laptop with the lab running | Bandit: no unreviewed finding in our code; pip-audit: no known vulnerability in any requirement file or in the packages inside the running containers; gitleaks: no secret anywhere in the Git history | ✅ Laptop, 5 Oct: Bandit 7,234 lines, no unreviewed finding; pip-audit 0 known vulnerabilities in the 3 requirement files and in the running `api` (34 packages) and `dashboard` (36); gitleaks 58 commits, no secret. The first scan had found F-10 and F-11 (fixed). `tests/test_security_scan.py` (11 tests) |
| **TC-28** | Start the lab and inspect every container as Docker runs it (the hardening check of `python -m tools.security_scan`); try to write a file inside the API container | All six containers read-only, all capabilities dropped (db and proxy keep only the named ones), `no-new-privileges`, memory and process limits; only the proxy publishes ports, on 127.0.0.1; the write is refused (read-only file system) | ✅ Laptop, 5 Oct: `[PASS] hardening 6 containers ...`; `touch /app/hacked.txt` → `Read-only file system`; all services healthy; 277 tests pass |
| **TC-29** | Upload sites with missing access or landlord details and a wrong phone format; read a site as each role; read the database directly; propose a phone correction as an Analyst and as an Engineer | VR-11 to VR-13 find every gap without repeating a value; Engineer sees full details, others `(provided)` and `****1234`, Intern nothing; the database holds only ciphertext and refuses clear text; only the Engineer may propose the change, and it is stored encrypted | ✅ `tests/test_site_details.py` (5 tests), `tests/test_rules.py`; `db_checks` 47/47 on PostgreSQL; seals made before migration `0014` still verified (14,940 of 14,940) |
| **TC-30** | Scan the seven generated samples (`tools/make_guard_samples.py`), the author's own harmless macro workbook, a damaged .xls, the department's dummy sheet, a clean workbook and a Word document with every RAN Guard check, Windows Defender included (`python -m tools.measure_guard`) | Each generated sample gets its expected verdict; every risky file is blocked or warned; no clean file is blocked (EM-12) | ✅ Laptop, 20 Oct: 8 of 8 risky files stopped (5 blocked, 3 warned), 0 of 3 clean files blocked or warned, every verdict as expected; median scan 0.02 s, longest 0.11 s; `tests/test_guard_content.py` (17 tests) |
| **TC-31** | Send `POST /guard/reports` with no token, a forged token, a user token and a revoked device token; use a device token on a user endpoint; send an unknown field, kind or reason code or a bad device name; enrol a computer as each role | Only a valid device token reports (202); everything else 401, 403 or 422; a device token opens nothing else; only the Admin enrols and revokes; a report carries no file name | ✅ `tests/test_guard_reports.py` (18 tests); live on the laptop: reports from `HussainDx3` in the audit chain (`guard:HussainDx3`) and on the Blocked files page. The limit of 60 reports a minute is configured, not load-tested |
| **TC-32** | Downloads watcher: a file that is still growing, browser temporary names, a file already there at the start, a second watcher; the installed program at sign-in with the macro sample and the DDE sample copied into Downloads; a report refused for good by the framework | Scanned once and only when finished; files already there left alone; the second watcher stops; the window appears for the blocked files only and the report reaches the dashboard; a refused report is dropped and does not hold back later ones | ✅ `tests/test_guard_watch.py` (8 tests), `tests/test_guard_outbox.py` (4 tests); laptop, 20 Oct: macro sample BLOCKED at 14:29 and DDE sample BLOCKED at 15:12, both `report sent=1`; the second watcher answered "already watching"; a clean document stayed quiet |
| **TC-33** | On the same laptop, a new **standard** Windows account (member of *Users* only, no Python of its own): install RAN Guard 1.2.0, scan from the right-click menu, let a sample land in Downloads, sign out and in again, then uninstall | Installs without administrator rights; scans without Python; the watcher starts by itself at sign-in; the uninstaller leaves no `Run` entry, program folder or log | ✅ 21 Oct: no administrator prompt; `where python` found only the Microsoft Store shortcut; DDE sample BLOCKED at 14:17; after signing out and in, the watcher started at 14:20:58 with nobody starting it and blocked the macro sample at 14:21; after uninstall `reg query` of the `Run` entry, the log folder and the program folder all "not found". A fresh Windows installation (virtual machine) was not tested |
| **TC-34** | Run `python -m tools.exposure_check` on the laptop with the lab up; explain each open port of the laptop and save them; open a test listener on 127.0.0.1:9999 and run it again | 8443 and 8080 open; 5432, 8000, 8501 and 2375 closed; every other open port explained, then PASS; the test listener reported as NEW and the check FAILS until it is closed | ✅ 22 Oct: project ports open, no forbidden port open; 12 ports of the laptop explained (Windows RPC and SMB, VMware, Windows Update, audio and game-clip programs) and saved; PASS. The test listener on 9999 was reported as NEW (FAIL), and so was Discord on 6463, opened after the baseline was saved; `tests/test_exposure_check.py` (8 tests) |
| **TC-35** | Capture the loopback traffic with Wireshark while signing in at `https://127.0.0.1:8443/dashboard/`, and while opening `http://127.0.0.1:8080/dashboard/` | 8443: only TLS, no user name or password readable; 8080: only a redirect to HTTPS, nothing sensitive in clear | ✅ 22 Oct: on 8443 TLS 1.3, the string `password` in none of the 5,976 packets captured; on 8080 `GET /dashboard/` answered with `301 Moved Permanently`, but the request carried the dashboard's `_streamlit_xsrf` cookie in clear (F-18, fixed the same day). Captures in `data/captures` (outside Git) |
| **TC-36** | Start the sensor inside Nginx's network (`python -m tools.ids_scan --live`), run the three lab scenarios once (`python -m tools.lab_scenarios`: six sign-ins with a user name that does not exist, `/docs` and `/openapi.json`, 25 paths that do not exist), stop the sensor; also run Suricata on the phase 1 captures | Each scenario raises its own rule (9100003, 9100004, 9100005) and nothing else of the lab's; on the 8443 traffic only TLS details; on the captures the cookie sent to 8080 (9100002) and the port scan (9100006) (EM-14) | ✅ 22 Oct, live: 33 HTTP requests read between Nginx and the API, and 32 TLS 1.3 connections from the laptop to Nginx whose content it could not read; 9100003 once (one alert for each five failures), 9100004 twice, 9100005 once. Offline: 9100002 on the 8080 capture; 9100006 four times on the Nmap capture, with three of Suricata's own stream events (a connection from a port to itself); on the 8443 capture TLS details only, no alert. The behaviour analysis raised nothing for the same sign-ins (F-19). `tests/test_ids_scan.py` |
| **TC-37** | Import the live run into the framework (`docker compose exec api python -m app.ids_import live`) twice; verify the audit chain; open the Security page; import names that are paths (`../../run/secrets`) and a damaged or very large `eve.json` | Each group of alerts becomes one `ids_alert` event and one SB-11 finding; the second import adds nothing; the chain stays intact; the findings appear with the source Network (Suricata); a path or a damaged file is refused and no payload, cookie or header reaches the chain | ✅ 25 Oct: `alerts=4 groups=3 imported=3`, behaviour analysis `new=3`; the audit chain verified intact on the Security page. `tests/test_ids_import.py` (13 tests): the second import adds nothing, Suricata's own stream events are left out, paths are refused, the page shows the source |
| **TC-38** | Check links without opening them: `python -m quality.links` on an https, an http IP address, a `javascript:` and a network-share link; the sample sheet `site_links.xlsx` (`python -m tools.make_link_samples`: ten sites with links written in cells, in `HYPERLINK` formulas and attached to cells) through `POST /sheets/check`; a CSV; a workbook whose link part is damaged; every check with the network switched off in the test | Verdicts ALLOW, WARN, BLOCK, BLOCK with their reasons; in the sheet SG-04 for the four dangerous links and SG-05 for the five to check, at their Excel rows, and none for the plain https link; the audit chain holds the counts only, no link; no check uses the network | ✅ 25 Oct, laptop: the four verdicts as expected. `tests/test_links.py` (40 tests): SG-04 ×4 and SG-05 ×5 at the right rows, a link's password shown as `***`, the log line `links_blocked=4 links_to_check=5` with no link in it, a damaged part gives no error |
| **TC-39** | RAN Guard 1.3.0 on the link samples (`python -m guard`): a workbook with an https link, with a `javascript:` link and with a shortener, a Word document that loads a remote template, Internet shortcuts to https and to `search-ms:`; the Check a link window from the Start menu | CLEAN for the https workbook and shortcut, WARNING for the shortener, BLOCKED for the script link, the remote template and the `search-ms:` shortcut; a network-share link reported once (by the content rule); the window shows the verdict and reasons and never opens the link | ✅ 25 Oct, laptop: all seven samples as expected (the sample sheet of TC-38 BLOCKED as well); the remote template blocked as "loads content from templates.lab.invalid as soon as it opens"; the window: `javascript:alert(1)` red, a `bit.ly` link yellow, `https://www.batelco.com` green. `tests/test_guard_links.py` (13 tests) |
| **TC-40** | Backup and restore drill (`python -m tools.restore_drill`): back up the lab, restore the backup into a scratch database, compare every table, read the copy with the lab's keys, restore it again with `--clean --if-exists`, run the migrations on an empty database; in the tests, a copy read with other keys, a restore error, a missing table and a `backups` folder Git would not ignore | Every table equal to the lab; audit chain intact against the anchors saved with the backup; every trusted record verified; the restore command works over an existing copy; a new database gets the same tables and schema version; the live database only read; the scratch databases removed even after a failure; other keys, errors and a folder Git would not ignore all fail | ✅ 25 Oct, laptop: 6.7 MB backup; 29 of 29 tables equal (201,984 rows) after both restores; 6,684 events and 357 anchors verified (178 from the saved anchor file); 33,654 of 33,654 records verified; the migrations ran to the end on an empty database (F-22 fixed); no backup in `git status` (F-23 fixed). `tests/test_restore_drill.py` (12 tests) |
| **TC-42** | Web access through the Cloudflare gate (27 Oct, laptop on the home network): open `https://lab.ranguard.tech/dashboard/` with the student's listed e-mail; with another of his e-mails, not listed; from a phone on mobile data; with the tunnel stopped (`sc stop cloudflared`); from the Polytechnic network | Listed e-mail: a code, then the lab's sign-in. Not listed: the same page, no code. Phone: the gate and the sign-in. Tunnel stopped: no page of the lab. Polytechnic: whatever its filter decides, never bypassed | ✅ 27 Oct: code received and signed in; the other e-mail got "a code has been emailed" and nothing arrived (inbox and spam), so the list cannot be guessed; the phone on 4G reached the sign-in; tunnel stopped: the gate still asked for a code, then Cloudflare error 1033; the Polytechnic's web filter blocked the new domain ("Web Page Blocked!"), the tunnel was stopped there |
| **TC-43** | The tunnel's own door and the live panels (after DC-42 and DC-43): route `lab.ranguard.tech` to `https://127.0.0.1:8444`; `tools.exposure_check`; `curl -I https://lab.ranguard.tech/dashboard/` without signing in; `https://lab.ranguard.tech/dashboard` (no final slash); a wrong password from a phone on mobile data while an Auditor watches the Audit log with *Live* on | 8444 a project port, PASS; 302 to the Cloudflare sign-in page, never the lab; redirect to `/dashboard/` on the same address; the `login_failed` event appears within 15 seconds with no click, and the security log shows the phone's public address, not the laptop's | ✅ 28 Oct, laptop on the home network: route moved to `https://127.0.0.1:8444`; `tools.exposure_check` PASS with 8444 a project port (four new ports of the laptop itself explained first: Windows network discovery, Discord, Medal, cloudflared's metrics); `curl -I` answered `302 Found` from Cloudflare (Bahrain) with `Location: https://<team>.cloudflareaccess.com/cdn-cgi/access/login/lab.ranguard.tech…`, no page of the lab; `https://lab.ranguard.tech/dashboard` opened at `/dashboard/`, no port; a sign-in from the phone (`eng3`, home Wi-Fi) and one from the laptop through the web address reached the API each with its own public IPv6 address, where an earlier local sign-in showed `172.19.0.1` (addresses not recorded here: personal data); with *Live* on at `127.0.0.1:8443`, a failed sign-in (`test3`) appeared within 15 seconds with no click. Tests: `tests/test_proxy.py` (the door, the address rule, the redirect, and the real Nginx where installed: an address from 8443 ignored, a malformed one ignored, IPv6 kept, logins counted per visitor), `tests/test_exposure_check.py`, `tests/test_dashboard_live.py` (5 tests) |
| **TC-44** | A one-hour sign-in that a refresh keeps (DC-44): sign in, open the Audit log, press F5; open a second tab; read `document.cookie` in the browser's console; Sign out, then F5; open the dashboard in another browser | After F5 and in the new tab: still signed in, on the same page; the cookie `__Host-ran-browser` is HttpOnly, Secure, SameSite=Strict and invisible to `document.cookie`; after Sign out and F5: the sign-in page; another browser: the sign-in page; `expires_in` 3600 | ✅ 28 Oct, laptop: `settings.jwt_expire_minutes` read 60 in the API container; F5 on the Audit log kept the page and the sign-in; a new tab opened signed in; after Sign out, F5 showed the sign-in page. The first build stopped with "This app has encountered an error" (F-28, fixed the same day). Still to check: another browser, and the cookie's flags (F12 > Application > Cookies) with `document.cookie`. Tests: `tests/test_dashboard_sessions.py` (10 tests, with a real sign-in, refresh and Sign out through the API), `tests/test_proxy.py` (the cookie on the real Nginx where installed), `tests/test_auth.py` |
| **TC-45** | Home (DC-34): sign in in turn as a RAN Engineer, a second RAN Engineer, an Auditor and an Intern; on Home, follow each link under *Your tasks* | Home is the first page after sign-in; its rows follow the role (an Intern sees the trusted data only); *Your tasks* lists only what that person may do: a correction proposed by someone else (never one's own), a finding for the Auditor that is not about them; each link opens the page that does it | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-46** | Any file for the month (DC-35), on *Monthly data* > *Add files*, with the demo month (`data_generator.generate --demo`): (a) the six CSV files renamed `a.csv` to `f.csv`; (b) five of them; (c) two copies of one table; (d) one `.xlsx` site sheet; (e) a `.docx` or an old `.xls` | (a) one upload, every table recognised by its columns; (b) refused: the missing table is named; (c) refused: the two file positions and the table are named, never a file name; (d) checked as a sheet and kept nowhere; (e) refused on the page with the reason, nothing sent. The audit log holds no file name | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-47** | One issue in full (DC-36): run the check on the demo upload; select an issue as a RAN Engineer, then as a Data Analyst | Severity, the quality dimension in one sentence, whether it blocks publication, status; what is wrong and what to do; the record as uploaded beside the trusted data with the named fields marked; the other issues on the record; corrections proposed; sensitive fields masked as the role requires; an Analyst sees only their own corrections | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-48** | The quality score of a check (DC-37): *Data quality* after the demo check, then after the corrected check | A score out of 100 with one decimal and its grade (never *Good* while a High issue is left; a score just under 100 is cut down, 99.9 and never 100.0, since DC-45); seven parts with their weights; the score of earlier runs as a line; issues by region; clean records by table | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-49** | One site in full (DC-38): *Site profile*, choose a region and a published site, as a RAN Engineer and as an Intern; open the page again with `?site=` in the address | Status, region, type and counts; one word for the seals of all its records (*Intact*); the record field by field, masked as the role requires; its network and equipment; its history (issues, corrections, anomaly findings) for the Engineer, none for the Intern; the `?site=` link opens the same site | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-50** | Quick and deep check (DC-39), *Monthly data* > Check tab: *Quick check*; *Deep check*; approve the two demo corrections (exclude the duplicate, fix the sector count), then *Quick check* again | Quick: an answer in seconds, records that would be published and held back by table and by reason, nothing stored (the run list unchanged; `quick_check` in the audit log); Deep: a stored run, an anomaly run and the score, step by step then one summary; after the corrections 3 demo sites held back (README) | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-51** | Accounts and devices (DC-40), as an Admin: change an account's role, disable it (tick the box), enable it, unlock a locked account; look at your own account; make an account with `app.users create --temporary` and reset it with `app.users reset` | Each action works and is in the audit log; nothing is offered on your own account (the API refuses it too); no password is ever shown on the page; in the command line the password is pasted hidden and `admin_action … actor=cli` enters the chain | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-52** | The audit log explorer (DC-41), as an Auditor: periods of 24 hours and 7 days; severity WARNING; event type `login_failed`; a user; words; select an event; type `eng 1` as the user and `a'; drop` as the words | Figures, events per day, the most frequent types and the matching events; the selected event's link *Intact* with both hashes shortened; the two bad filters refused on the page before any request | ⏳ Pre-UAT check, to run 29–31 Oct |
| **TC-53** | The two fixes before the UAT (DC-45): rebuild; *Data quality* for a run with a High issue; *Check a sheet* with the demo sheet; as a RAN Engineer, run the anomalies again on the upload of one lab dataset (upload 68) | A score under 100 never reads 100 (for example 99.9 with *Fair*); a fresh anomaly run on upload 68 has no AN-05 finding, and Home shows that run's figures, not 997 | ✅ 29 Oct, on the laptop as a RAN Engineer: *Data quality* read **99.9 (Fair)**; a Deep check of upload 68 stored run 22 and anomaly run 43 with **0 findings and 0 sites at high risk** (anomaly run 42 had 997). Tests: `tests/test_run_quality.py` (99.96 reads 99.9, shares 99.99 and 66.66, the ring's text), `tests/test_sheet_analysis.py`, `tests/test_anomalies.py` (half and 85% of the trusted sites: no finding; 90%: the missing sites) |
| **TC-54** | The Deep check for every role (DC-46): on an upload with an approved correction, *Deep check* as a RAN Engineer, then as a Data Analyst; after each, select an issue in the list, then another | Both runs are *with corrections*, with the same number of issues; after each Deep check the run list names the new run, and the issues selected stay those of the new run | ⏳ To run on the laptop. Tests: `tests/test_quick_deep_check.py` (an Analyst's and an Engineer's Deep check apply the same approved correction; `apply_corrections` refuses any other value; the run list set to the new run). The browser behaviour was reproduced and its fix seen in Chromium with Streamlit 1.66 in the development sandbox |
| **TC-55** | The tunnel's door (DC-48), through `https://lab.ranguard.tech` after the gate: `/docs`, `/openapi.json`, `/health`, `/`, `/dashboard/`; then `https://127.0.0.1:8443/docs` on the laptop | Through the web address: 404 `{"detail":"Not Found"}` for the first three, `/` goes on to the dashboard, the dashboard opens; on the laptop the documentation still opens | ⏳ To run at home. Tests: `tests/test_proxy.py` (the real Nginx: ten paths refused on the door, among them `/dashboard/../docs` and `/dashboard/%2e%2e/docs`, none reaching the lab; the dashboard served; every path still served on the laptop's door). In the development sandbox, the real dashboard behind the real Nginx opened through the door in Chromium: `/` went on to the sign-in page, its WebSocket worked, and nothing was asked for outside `/dashboard/` |

**Summary:** 40 passing, 0 partly, 0 planned. 497 automated tests: in the full run of 25 Oct, 473 passed and 12 skipped on the laptop (they need Nginx, Streamlit, Suricata or `sh` installed there), 0 failed (`docs/evaluation.md`, section 10); the 12 restore-drill tests added later passed on the laptop the same day.

### 6.3 Entry and exit criteria

- **Every build:** all automated tests pass before a pull request is merged.
- **Each milestone:** `db_checks` passes 13/13 (or more as checks are added), and the threat model status is updated.
- **M6 (Week 7):** TC-01 to TC-20 pass; no unresolved high-severity finding from Bandit, pip-audit, gitleaks or ZAP (EM-08); RBAC matrix test shows 100% of unauthorised requests blocked and 0 false denials (EM-07).
  **Met on 5 Oct** (full evaluation run, `docs/evaluation.md`) and again on 13 Oct: TC-01 to TC-29 pass; every scan PASS and ZAP 0 medium or high; 125 of 125 unauthorised requests refused and 0 of 110 wrongly refused. On 20 Oct, with RAN Guard: TC-01 to TC-32 pass (TC-33 on 21 Oct); 392 automated tests (384 passed, 8 skipped on the laptop); security scan PASS (Bandit 11,252 lines with no unreviewed finding, pip-audit, hardening, gitleaks 109 commits).

---

## 7. Mentor review of the roles (4 October 2026)

| # | Question | Answer (summary) | Effect on the design |
|---|---|---|---|
| 1 | Do the five roles match how the Radio back-office team works, or is a role missing? | Correct; each role description confirmed (Admin manages accounts only and cannot change RAN data; Engineer; Auditor; Intern) | No change |
| 2 | Should Data Analysts ever see precise coordinates, or is a 1 km grid enough? | "Correct" (read as: the 1 km grid is enough) | No change; confirmed at M2 (section 8) |
| 3 | Are engineers responsible for particular regions? | No | No region-based limits (DC-13) |
| 4 | Is a four-eyes approval realistic for every correction? | The four-eyes rule was confirmed; on this question the mentor added that the **Admin should approve changes** | Kept as built: a second RAN Engineer approves (decided at M2, DC-21) |

**Who approves corrections (decided at M2, 7 Oct).** Letting the account Admin also approve data changes would
combine two powers in one person: someone who can create accounts could create one, propose a change
with it and approve that change, which defeats the four-eyes rule (SoD-1) and breaks SoD-2 ("the Admin
cannot change RAN data"). Separation of duties (NIST SP 800-53 AC-5; ISO/IEC 27001:2022 control 5.3)
therefore keeps account management and data approval apart. The mentor most likely means a senior
person rather than the system administrator, so a separate approver role (for example *RAN Supervisor*, the team lead) was proposed
at M2. The review decided to keep the design as built: a **second RAN Engineer** approves every correction,
the Admin manages accounts only, and nobody ever approves their own proposal (DC-21). A dedicated approver
role remains an option for a production system.

## 8. M2 review decisions (7 October 2026)

| # | Question | Decision | Effect |
|---|---|---|---|
| 1 | Who approves corrections? (the mentor had suggested the Admin, section 7) | Keep as built: a second RAN Engineer approves; the Admin manages accounts only | DC-21; no code change |
| 2 | Is Batelco's 5G non-standalone (each 5G cell needs a 4G anchor on its sector)? | Yes (NSA) | VR-14 stays; its suggested action no longer says "to be confirmed" (rule catalogue 1.3, wording only, checks unchanged); data dictionary v0.4 |
| 3 | Are the thresholds right? Site moved more than 200 m (AN-01), capacity changed tenfold (AN-06), sectors closer than 20° (AN-07), more than 10% of sites changed in one upload (AN-08), record older than two years (VR-10) | Keep | No change |
| 4 | Is the masking right? Only RAN Engineers see precise coordinates and full serial, access and landlord details; the other roles see coordinates to 2 decimals (about 1 km) and only the last 4 digits of serial and phone numbers, Interns none of the sensitive details; exports are masked for every role | Keep | Confirms section 7, question 2 |
| 5 | Should the system use Batelco's real site-ID format? | No: keep the synthetic format `BH-<REGION>-<NNNN>` | No change; synthetic-only data as in the proposal |

Still open: the list of allowed bands per technology (data dictionary, "illustrative list") was not
discussed; it stays as built until the mentor reviews it.

## 9. Mentor recommendation: practical cyber-security tools (18 October 2026)

| # | Recommendation | Decision | Effect |
|---|---|---|---|
| 1 | Scan any file (for example an Excel workbook) before it is opened, and any link before it is opened | Adopted: a file guard, built as RAN Guard on the staff computers (DC-27, DC-28), with its reports in the audit chain (DC-26); a link check that never opens the link | Phase 2 built 19 and 20 Oct (SR-17, EM-12 met, TC-30 to TC-32); phase 4, the link check, built 25 Oct for sheets, Office files, Internet shortcuts and a Check a link window (DC-30, SR-18 done, TC-38, TC-39) |
| 2 | Use the practical tools of the field (the mentor listed, among others, Wireshark, Kali Linux, Metasploit and scikit-learn) | Adopted with the defensive tools: Nmap, Wireshark, Suricata, ClamAV, oletools, YARA and scikit-learn. Kali Linux and Metasploit are not used: they are attack frameworks, and the defensive tools cover what the project needs | DC-25; tools approved by the mentor on 18 Oct; all used by 25 Oct except ClamAV (deferred, DC-27): Nmap and Wireshark (phase 1), oletools and YARA (phase 2), Suricata (phase 3), scikit-learn (phase 5, DC-31) |
| 3 | Combine networking and cyber security, hands-on | Adopted: the network around the system is checked and monitored (phases 1 and 3), and the student does at least 80% of the practical work | Phase 1 done 22 Oct (EM-13, TC-34, TC-35); phase 3 done 22 and 25 Oct (EM-14, DC-29, TC-36, TC-37); SR-19 done |

All work stays in the local lab (`127.0.0.1`); the company network is never scanned or captured.

---

*AI assistance: this draft was prepared with Claude from the approved proposal, the threat model and the current code. The author reviewed it.*

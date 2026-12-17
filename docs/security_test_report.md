# Security Test Report

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Deliverable** | #10 Security Test Report with evidence (proposal, deliverables table) |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.22 draft, 17 December 2026 (F-33: the laptop's tunnel started on the company network on 29 Oct, stopped the same morning and disclosed; recorded here, where it was missing) · 1.21 draft, 8 December 2026 (F-41: a change to Nginx's settings alone was deployed to the server's files but not to the running Nginx; `deploy.sh` now recreates the proxy) · 1.20 draft, 8 December 2026 (F-40: Cloudflare added its Web Analytics script to the dashboard's pages; the security policy blocked it; switched off, and the pages now say `no-transform`) · 1.19 draft, 9 November 2026 (F-38: a tunnel token seen in a chat during the move to Azure; the tunnel deleted and made again) · 1.18, 5 November 2026 (F-37: two tabs signed in as two people became one after a refresh; one sign-in per tab, DC-54) · 1.17, 4 November 2026 (recommendation 12 in part: ClamAV scans *Check a file* in a container of its own, DC-53, T-62; its hardening to be checked on the laptop, TC-61) · 1.16, 3 November 2026 (the full scan of 3 Nov: every check PASS, ZAP on 33 read endpoints 0 medium or high; F-35: the scan counted two audits that could not run as vulnerabilities; F-36: the API ran out of database connections during ZAP and 39 security events were not written to the audit chain) · 1.15, 1 November 2026 (F-34: the dashboard could check sheets only, and a check without Windows Defender would call a PDF with a launch action, a script or a program inside a ZIP clean; fixed by *Check a file*, DC-51; TC-58 to run) · 1.14, 29 October 2026 (F-29: a score read 100.0 beside the grade Fair; F-30: 997 sites reported missing from an upload of half the trusted data; both retested on the laptop, TC-53; F-31: the run list named the old run after a Deep check; F-32: an Analyst's Deep check left out the approved corrections) · 1.13, 28 October 2026 (F-27: a date filter that read a number as a moment in 1970; F-28: the dashboard image without its new module) · 1.12, 28 October 2026 (F-24: the dashboard refused through the tailnet name; F-25: every web visitor seen as the laptop; F-26: the dashboard redirect named port 8443; web access, TC-42) · 1.11, 25 October 2026 (backup and restore practised, TC-40, section 7.14; F-22: a first installation stopped at migration 0010; F-23: backups not ignored by Git) · 1.10, 25 October 2026 (F-21: a RAN Guard update stopped while its watcher was running; RAN Guard 1.3.1) · 1.9, 25 October 2026 (OWASP ZAP again, signed in as an Auditor: 27 read endpoints, 0 medium or high, section 7.5) · 1.8, 25 October 2026 (links checked without opening them, phase 4: TC-38 and TC-39, section 7.13; F-20 found by pip-audit and fixed) · 1.7, 25 October 2026 (intrusion detection with Suricata, phase 3: F-19, TC-36 and TC-37, EM-14 in section 7.12) · 1.6, 22 October 2026 (network phase 1: Nmap and Wireshark, F-18, TC-34 and TC-35, EM-13 in section 7.11) · 1.5, 21 October 2026 (TC-33: RAN Guard on a new standard account, section 7.10) · 1.4, 20 October 2026 (RAN Guard, the file guard on the staff computers: F-15 to F-17, TC-30 to TC-32, EM-12 in section 7.10; figures of 20 Oct) · 1.3, 13 October 2026 (figures of the full evaluation run on the laptop, 13 Oct) · 1.2, 13 October 2026 (F-14: stress test of the sheet check, before release) · 1.1, 11 October 2026 (F-13 and the incident record, section 7.9) |
| **Test period** | 27 September – 25 October 2026 |
| **Related documents** | `threat_model.md` (threats, findings, security requirements), `design_spec.md` (test plan, section 6), `evaluation.md` (measured results) |

## 1. Summary

The prototype was tested against the security requirements SR-01 to SR-17 of the threat model with
static analysis, dependency and secret scanning, an inspection of the running containers, a dynamic
scan with OWASP ZAP, an injection test of every read parameter, a role-by-endpoint access-control
test, database privilege checks, 40 abuse-case test cases and a hands-on walkthrough of the whole
workflow by role. RAN Guard, the file guard on the staff computers (added 19 and 20 October), was
measured on every risky and clean test file and tested end to end on the author's laptop, from a
download to the dashboard (section 7.10). The network around the lab was checked with Nmap and Wireshark
(section 7.11) and watched with Suricata, a network intrusion detection system, whose alerts now reach the
audit chain and the dashboard (section 7.12). Every link in a sheet, in an Office file or pasted into RAN
Guard is now checked without being opened (section 7.13). A backup of the lab was restored into a scratch
database and read back with the lab's keys, and a new database was built from zero (section 7.14).

| Result | Figure |
|---|---|
| Findings raised during testing | **23** (1 High, 11 Medium, 11 Low): F-01 to F-23 |
| Findings fixed and retested | **23 of 23** (F-07 accepted with a short lock as residual; for F-13, alerting a person is a recommendation, section 9; F-19 covered by the network view) |
| Security test cases passed | **40 of 40** (TC-01 to TC-40) |
| Security requirements met | **19 of 19** (SR-01 to SR-19; SR-17 on the staff computers) |
| Unauthorised requests refused | **125 of 125**; authorised requests wrongly refused: **0 of 110** (evaluation run, 13 Oct) |
| Injection requests | **1,260**: no server error, no echoed payload, no data returned, database unchanged |
| OWASP ZAP (27 read endpoints, signed in as an Auditor, 25 Oct) | **0 high, 0 medium, 0 low**; 3 informational (reviewed). On 11 Oct, as a RAN Engineer (21 endpoints): 0 high, 0 medium, 1 low (by design) |
| Bandit, pip-audit, gitleaks, container hardening | **All PASS** after F-20 was fixed (25 Oct; the evaluation run before the fix showed pip-audit and gitleaks FAIL, section 7.2 and 7.3) |
| Network exposure (EM-13) | Only **8443 and 8080** open of the project; database, API, dashboard and Docker API **closed**; the word `password` in **none of 5,976** captured packets on 8443; on 8080 only a redirect, and one cookie in clear (F-18, fixed) |
| Link check | Every link judged on its text and **never opened** (the tests fail if a check uses the network); in the sample sheet **4** links blocked and **5** to check; RAN Guard: **7 of 7** link samples with their expected verdict, a remote template blocked |
| Intrusion detection (EM-14) | **3 of 3** scripted scenarios raised their own alert live, between Nginx and the API; in the captures, the cookie sent to 8080 and the port scan; alerts in the audit chain as findings SB-11, chain intact |
| RAN Guard (EM-12) | **8 of 8** risky test files stopped (5 blocked, 3 warned); **0 of 3** clean files blocked or warned |
| Backup and restore (TC-40) | Backup restored twice into a scratch database: **29 of 29** tables equal (201,984 rows), chain intact (6,684 events), **33,654 of 33,654** records verified with the lab's keys; a new database built from zero |
| Database privilege checks (`db_checks`) | **47 of 47** |
| Automated tests | **497**: in the full run of 25 Oct, 473 passed and 12 skipped on the laptop (they need Nginx, Streamlit, Suricata or `sh` installed there), 0 failed; the 12 restore-drill tests added later passed on the laptop the same day |

No high or medium finding is open. The exit criteria of milestone M6 (design spec, 6.3) were met on
5 October 2026.

## 2. Scope and rules of engagement

* **In scope:** the lab prototype on the author's laptop: Nginx, the FastAPI application, the Streamlit
  dashboard, the scheduled jobs, the migration service and PostgreSQL, started with Docker Compose; and
  RAN Guard installed on the same laptop (right-click, double-click, Downloads watcher, reports).
* **Test files:** harmless only: samples generated by `tools/make_guard_samples.py` (each holds one risky
  part and nothing that runs), a workbook with the author's own harmless macro and a damaged file. No
  real malware; the EICAR test file is removed by Windows Defender's real-time protection as soon as it
  is saved, so RAN Guard never sees it.
* **Network scenarios:** three scripted attacks (`tools/lab_scenarios.py`), sent only to
  `https://127.0.0.1:8443` with a user name that does not exist, so no account was locked.
* **Data:** synthetic only. No real Batelco record, site, landlord or phone number was used.
* **Authorisation:** every test targeted the author's own lab on `127.0.0.1`. No Batelco system and no
  third-party system was scanned.
* **Out of scope:** the host operating system and Docker itself, a compromised administrator (see the
  residual risk in section 9), physical security, and load or stress testing beyond the rate limits.

## 3. Test environment

| Item | Version |
|---|---|
| Laptop | Windows, Docker Desktop, Python 3.12.10 (the same version as the containers) |
| Containers | `python:3.12-slim`, `postgres:17-alpine`, `nginx:1.27-alpine`; Streamlit 1.66.1 with Pillow 13.0.0 (F-20) |
| Scanners | Bandit 1.9.4, pip-audit 2.10.1, gitleaks 8.18.4 (`zricethezav/gitleaks`), OWASP ZAP 2.16.1 (`zaproxy/zap-stable`) |
| Test framework | pytest 9.1.1 with an in-memory database; the key tests were also run against PostgreSQL |
| Network tools | Nmap 7.992 with Npcap 1.89 (loopback capture), Wireshark 4.6.9, Suricata 8.0.7 (`jasonish/suricata:8.0.7`) with the ET Open rules (`suricata-update`) |
| RAN Guard | Windows Defender (`MpCmdRun`), oletools 0.60.2, yara-python 4.5.4; built with PyInstaller 6.22.3 and Inno Setup 7.1.0; RAN Guard 1.2.0 (20 and 21 Oct), 1.3.0 and 1.3.1 (25 Oct) |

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
| Abuse cases | pytest, live checks | TC-01 to TC-40 (section 6) | all |
| File-guard measurement | `python -m tools.measure_guard` | Every RAN Guard check, Defender included, on harmless risky samples and real clean files; nothing reported | SR-17, SR-18 |
| Port scan | Nmap through `python -m tools.exposure_check` | Every TCP port of 127.0.0.1 against the design | SR-08, SR-19 |
| Packet capture | Wireshark on the loopback adapter | What crosses the network during a sign-in on 8443 and a request to 8080 | SR-08, SR-19 |
| Link check | `python -m quality.links`, the sheet check, `python -m guard` on harmless link samples | Verdicts on dangerous and suspicious links, with the network switched off in the tests | SR-18 |
| Intrusion detection (NIDS) | Suricata through `python -m tools.ids_scan`, with ET Open and the lab's own rules | The phase 1 captures offline; live, the traffic between Nginx and the API during three scripted scenarios; the alerts imported into the audit chain | SR-07, SR-19 |
| End-to-end test | Installed RAN Guard, the Downloads folder, the dashboard | A blocked file from the download to the Blocked files page | SR-17 |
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
| F-15 | Low | Windows Defender was given a relative path, answered "file not found" (exit code 2, which also means "threat found"), and a clean document was blocked | Manual test of a clean .docx | Full path always; the verdict read from Defender's own words; a failed scan is a warning, never clean | EM-12 run: 0 of 3 clean files blocked |
| F-16 | Medium | A report the framework refused for good (422) stayed first in RAN Guard's outbox, so no later report from that computer would have reached the dashboard | Code review before new reason codes were released | Reports refused with 400 or 422 dropped and counted; the API, RAN Guard and the dashboard share one list of codes, checked by a test | `tests/test_guard_outbox.py`; live `report sent=1 waiting=0 dropped=0` |
| F-17 | Low | The security scan failed on `main` after RAN Guard was merged: three Bandit findings without a review, five review notes in the wrong format | `tests/test_security_scan.py` | Each finding reviewed and marked with its reason | Security scan PASS (Bandit 11,252 lines) |
| F-18 | Low | The dashboard's `_streamlit_xsrf` cookie had no `Secure` flag, so the browser also sent it in clear text to port 8080 | Wireshark, request to 8080 | Nginx makes every cookie `Secure` and `SameSite=Strict` | Through Nginx: `SameSite=Strict; Secure`; test (section 7.11) |
| F-19 | Low | Password guessing with a user name that does not exist raised no security finding: SB-01 counts failures per existing account, SB-02 needs five accounts | Lab scenario with Suricata (TC-36): the network rule fired, the behaviour analysis did not | The network alert is imported into the audit chain and raised as SB-11 | Live, 25 Oct: SB-11 finding for rule 9100003 (section 7.12) |
| F-20 | Medium | The dashboard image carried Pillow 12.3.0 (a dependency of Streamlit, not pinned) with 37 published advisories, all fixed in 13.0.0 | pip-audit, evaluation run of 25 Oct (EM-08 No) | Streamlit 1.66.1 and Pillow 13.0.0 pinned | pip-audit: 0 known vulnerabilities; dashboard tests pass |
| F-21 | Low | Updating RAN Guard stopped with "Access is denied" on `RAN Guard.exe` while the old version's Downloads watcher was running | Installing 1.3.0 over 1.2.0 on the laptop | The installer stops RAN Guard before copying and starts the watcher again; RAN Guard 1.3.1 | 1.3.1 installed over 1.3.0 with the watcher running, no error; installer test |
| F-22 | Medium | A first installation on an empty database stopped at migration `0010` ("column sites.access_info does not exist"): a new laptop, or a restore onto one, would not have started | A first installation from an empty database while the restore drill was prepared | Migration `0010` names the fields of its own revision; the drill builds an empty database from zero every month | On the laptop: migrations ran to the end on an empty database, 29 tables and the same schema version; `tests/test_restore_drill.py` |
| F-23 | Low | The `backups` folder of the runbook was not ignored by Git, so `git add .` would have committed a database backup with password hashes and encrypted values | Review of the backup procedure | `backups/` and `*.dump` in `.gitignore`; the drill refuses to run otherwise | `git status` after the drill: no backup listed; test |
| F-24 | Low | Opened through the tailnet name (`https://<laptop>.<tailnet>.ts.net:8443/dashboard/`), the dashboard was refused (403): Nginx passed the host without its port, so Streamlit's WebSocket check saw an origin that did not match | First try of access for invited devices, 25 Oct | Nginx passes the host exactly as the browser sent it (`proxy_set_header Host $http_host`) on the dashboard's location | To record with TC-41 (an invited device opens the dashboard through the tailnet name) |
| F-25 | Medium | Through the Cloudflare tunnel every web visitor would reach Nginx from the laptop's own address: one person's wrong passwords would block everyone at Nginx's login limit, and the audit log could not tell visitors apart (T-54) | Review of the web access design, 28 Oct, before anyone else is invited | The tunnel's own Nginx door (444 on `127.0.0.1:8444`); only there the visitor's address comes from `CF-Connecting-IP`, when it is an address; ignored on 8443 (DC-42) | `tests/test_proxy.py`, with the real Nginx where installed; on the laptop, 28 Oct (TC-43): a phone and the laptop reached the API through the tunnel each with its own public address, not Docker's `172.19.0.1` |
| F-26 | Low | `https://lab.ranguard.tech/dashboard` (no final slash) would be sent to `https://lab.ranguard.tech:8443/dashboard/`, a port that does not exist on the web address | Review of the Nginx configuration while setting up web access, 27 Oct | The redirect carries no host or port (`absolute_redirect off; return 301 /dashboard/`) | `tests/test_proxy.py`; on the laptop, 28 Oct (TC-43): `https://lab.ranguard.tech/dashboard` opened at `/dashboard/`, no port |
| F-27 | Low | `GET /audit/events?since=-1` read the number as a Unix time (a moment in 1969) and returned every event: a filter that silently matches everything | The automated injection test (`tests/test_injection.py`: 18 payloads on every GET parameter) while building the audit log explorer, 26 Oct | `since` and `until` accept ISO 8601 moments only (a pattern, then a real date); anything else is refused with 422 | `tests/test_dashboard_audit.py` (`since=-1` and `2026-13-40` refused) and `tests/test_injection.py` pass |
| F-28 | Low | After the change that keeps a sign-in across a refresh, the dashboard stopped as soon as it started in Docker ("This app has encountered an error"): its image copies a fixed list of files and the new `sessions.py` was not on it, while every test passed because the tests read the source folder | Trying the change on the laptop before merging, 28 Oct | `sessions.py` added to the image's list; a test checks that every module of the dashboard is copied into its image | On the laptop: rebuilt, the dashboard healthy and a refresh kept the sign-in (TC-44); `tests/test_dashboard_sessions.py` |
| F-29 | Low | A run with a High issue among thousands of records scored 99.96, shown as "100.0" beside the grade *Fair*; the sheet's ring, with no decimal, would show 99.6 as "100" the same way. Rounding up hid that the data had a problem | The Data quality page on the laptop, 27 Oct | Scores and shares are cut down, never rounded up; only a perfect one reads 100 (DC-45) | `tests/test_run_quality.py`, `tests/test_sheet_analysis.py`; on the laptop, 29 Oct (TC-53): *Data quality* read 99.9 (Fair) |
| F-30 | Medium | Home showed 997 anomaly findings and 997 sites at high risk: AN-05 counted an upload of one of the lab's two datasets, exactly half of the trusted sites, as a full export and reported every site of the other as missing. Engineers in the UAT would have read it as an incident | Home and the Anomalies page on the laptop, 26 to 28 Oct | AN-05 only for an upload holding at least 90% of the trusted sites (DC-45); accepted: an export cut short by more than 10% is not reported site by site | `tests/test_anomalies.py`; on the laptop, 29 Oct (TC-53): a new anomaly run on upload 68 had 0 findings and 0 sites at high risk |
| F-31 | Low | After a *Deep check*, the run list on *Monthly data* still showed the old run's name while the issues below were the new run's; the next click went back to the old run, so an issue selected from the new run opened one of the old (seen: the list read *Run 21* above the issues of run 22, then issue 2481 of run 21 opened) | The check before the UAT on the laptop, as a RAN Engineer, 29 Oct (TC-47) | The run list is set to the new run instead of having its choice removed (DC-46) | Reproduced in Chromium with Streamlit 1.66 in the development sandbox: removed, the next click used the old run; set, it kept the new one. `tests/test_quick_deep_check.py`; on the laptop: TC-54, to do |
| F-32 | Low | A Data Analyst's *Deep check* of upload 68 ran the upload as it came (15 issues, 5 High) where an Engineer's gave 14 and 4: the page looked for approved corrections in its own list, and an Analyst may read only their own requests. The same upload gave different results by role | The check before the UAT on the laptop, as a Data Analyst, 29 Oct (TC-47) | The API decides whether approved corrections apply (`"apply_corrections": "if_any"`), the same for every role (DC-46) | `tests/test_quick_deep_check.py`; on the laptop: TC-54, to do |
| F-33 | Medium | The laptop's Cloudflare tunnel ran on the company network: on the morning of 29 Oct the student started it by habit while the laptop was on the company network, against the lab's own rule written the day before (`handover/web_access.md`, section 7: never on the company or Polytechnic network). The data was synthetic, no web port was open and Cloudflare Access stood in front of every page | Disclosed by the student the same morning | Stopped at about 09:57 the same morning; from then on the laptop's tunnel was checked stopped every day. Since 9 Nov the tunnel runs on the Azure server and the laptop's is disabled; the runbook's *Never* (section 13) names the tunnel on the company or Polytechnic network without written approval | Checked every day until 9 Nov; the laptop's tunnel disabled since |
| F-34 | Medium | The dashboard could check a sheet's data only (.xlsx and .csv); a person without RAN Guard (Interns, testers, visitors to the web address) had no way to check any other file before opening it. And without Windows Defender, RAN Guard's own checks looked into Office files and ZIP packages only: a PDF with a launch action, a PowerShell script, or a ZIP holding a program came out CLEAN | Testers' suggestion on the dashboard, 1 Nov; then a review of what RAN Guard's checks see without the antivirus (in the development sandbox, a ZIP holding a program was CLEAN) | *Check a file* for every role, with RAN Guard's checks on the server in a limited process; the checks grown for PDF, RTF, scripts, what a ZIP holds and other archives, in RAN Guard 1.5.0 too (DC-51, T-59, T-60) | `tests/test_file_check.py`, `tests/test_dashboard_files.py`; on the laptop: TC-58, to do |
| F-35 | Low | With no answer from PyPI (the laptop's name lookup failed for a moment), the scan said '2 known vulnerabilities' for the running containers: it counted the two audits that could not run as findings | The full scan of 3 Nov on the laptop; a rerun with the network back gave 0 known vulnerabilities in 169 pinned and 80 installed packages | An audit that cannot run is listed as *not checked* and still fails the check, but never counts as a vulnerability (`tools/security_scan.py`) | `tests/test_security_scan.py`; merged 3 Nov (#94) |
| F-36 | Medium | During the ZAP scan the API ran out of database connections: each request holds one, and the audit chain took a second one from the same pool (5 + 10) to write the request's security event, so under load every connection was held by requests waiting for one more. Requests waited 30 s and failed, and those events were lost from the audit chain: 353 `QueuePool limit` errors and 39 `audit_write_failed` in the API's log. ZAP itself reported PASS | Reading the API's log after the full scan of 3 Nov on the laptop; reproduced in the development sandbox on PostgreSQL 16 (15 requests at once: 1 of 15 events lost after the pool timeout) | The audit chain has its own two connections (`app/db.py` audit_engine) in the API, the jobs and the IDS import; a request that finds no free connection gets 503 *The service is busy; try again in a minute* with Retry-After, logged as `service_busy` | `tests/test_busy.py`; in the sandbox 40 requests at once: 40 of 40 events, none failed; merged 3 Nov (#94); on the laptop: TC-60, to do |
| F-37 | Low | In one browser, two tabs signed in as two people (admin1 and eng4) both became the last one to sign in after a refresh: the dashboard remembered one sign-in per browser (DC-44), so a tab could silently change whom it acts as, and its actions would be logged under the other account | Manual test on the laptop, 5 Nov, while checking two roles at once | One sign-in per tab (DC-54): a random tab identifier in the address, made at every sign-in and used only with the browser's HttpOnly cookie; a new tab signs in; Sign out forgets that tab only | `tests/test_dashboard_sessions.py` (two tabs, two people; a signed-out tab never takes another's); on the laptop: TC-62, to do |
| F-38 | Medium | The token of the first tunnel made for the Azure server appeared in a chat: the whole terminal screen, with the `cloudflared service install` command and its token, was copied to report that the install had worked. Whoever holds the token can run a connector of that tunnel and receive its visitors. Two more ways to the same leak were found while fixing it: `systemctl status cloudflared` prints the service's command line, token included, and the command stays in the shell's history unless it starts with a space | The student's own report while moving the lab to Azure, 9 Nov (the tunnel had no route yet, so no visitor ever reached it) | Within about five minutes: the service uninstalled and the admin's history cleared (`history -c`); the tunnel deleted in Cloudflare (its token dies with it); a new tunnel, `ranguard-azure`, installed with the command pasted after a space (`HISTCONTROL=ignoreboth`) and the screen cleared; checked with `systemctl is-active` and `is-enabled` only. The rule is now in `DEPLOYMENT.md` (section 6, step 5), `web_access.md` (sections 6 and 7) and the runbook (section 13). Open: the token is still readable on the server by any local account, in the service file and the process list (T-64) | The new tunnel *Healthy* with its own token (it ends differently on Cloudflare's page); the old tunnel gone from the list; the routes added to the new tunnel only |
| F-39 | Low | The same upload showed a different workflow step by role: with eng3's correction approved by eng2, a Data Analyst's *Home* said upload 77 was at *4. Correct* while an Auditor's said *5. Check again*. The steps were counted from the corrections the user may read, and an Analyst reads only their own (as in F-32) | Manual tests on the server, 17 Nov, as `auditor2` and a Data Analyst test account (TC-45, TC-47) | `GET /corrections/counts` gives every reader the numbers of an upload's requests by status, without the requests; *Home* and *Monthly data* count the steps from it (DC-59) | `test_every_role_sees_the_same_step_though_an_analyst_reads_only_their_own_corrections`; on the server: to retest after the merge (TC-67) |
| F-40 | Low | Cloudflare added its own script to the dashboard's pages served through the web address: `static.cloudflareinsights.com/beacon.min.js`, its Web Analytics (*Real User Measurements*), which Cloudflare switches on by default for a site behind it. Had it run, a script that is not ours would have run in the dashboard and sent each page's address, with `?tab=` and `?site=`, and its timings to Cloudflare | The student's browser console on the server, 8 Dec, while running TC-76 (f) at `ranguard.tech/dashboard/map`: "Loading the script … violates the following Content Security Policy directive: script-src … The action has been blocked" | Blocked from the start by the dashboard's security policy (scripts from this site only). Switched off in Cloudflare: *Web Analytics* > `ranguard.tech` > *Manage site* > *Real User Measurements (RUM)*: *Disable* (8 Dec; the setting appears only once the site is added to Web Analytics). The dashboard's pages now say `Cache-Control: no-store, no-transform`, so a proxy on the way must not change them, and Streamlit's own `Cache-Control` is hidden (DC-71) | After *Disable*, the console showed no `cloudflareinsights` line (8 Dec); `test_no_proxy_on_the_way_may_change_the_dashboards_pages` (real Nginx), `test_the_dashboard_sets_its_caching_once_and_only_pages_say_no_transform`; on the server: TC-77 to run after the merge |
| F-41 | Medium | A change to Nginx's settings alone reached the server's files but not the running Nginx: the server said `deployed cfcad03d59a0: healthy` and its files held DC-71, yet the dashboard still sent the old headers (`cache-control: no-cache` and `Cache-Control: no-store`, no `no-transform`). Nginx reads its settings only when it starts, and `deploy.sh` restarted it only when the API or the dashboard was recreated (`depends_on` with `restart: true`). A security fix in the headers would have looked deployed without being live | TC-77 (a) on the server, 8 Dec, with `curl` after the deployment of `cfcad03` (expected beforehand, from how `deploy.sh` works); DC-71 was the first change since 9 Nov that touched `infra/nginx` alone (`git log`). The runbook already said so for the laptop (a change under `infra/nginx/` needs `--force-recreate proxy`) | `deploy.sh` recreates the proxy after `docker compose up -d` whenever `infra/nginx` changed between the running and the new commit, or nothing ran before (DC-72); for `cfcad03`, the proxy was recreated by hand (`docker compose up -d --force-recreate --no-deps proxy`, 8 Dec) | After that, on the server: one `Cache-Control: no-store, no-transform` for the page, one `Cache-Control: no-store` for the style file, `/health` ok (8 Dec); `test_the_proxy_is_recreated_when_and_only_when_its_settings_changed` (`deploy.sh` run for real); on the server: TC-78, at the next change to `infra/nginx` |

Full descriptions: threat model, section 7.

## 6. Security test cases

All 40 test cases pass. Detailed expected results and test names: design spec, section 6.2.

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
| TC-30 | Every RAN Guard check on 8 risky and 3 clean files (EM-12) | All risky files stopped, every generated sample with its expected verdict, no clean file blocked or warned |
| TC-31 | Reports with no, forged, user, revoked and wrong-audience tokens; unknown fields and codes; enrolment by each role | Only a valid device token reports; the rest 401, 403 or 422; only the Admin enrols |
| TC-32 | Downloads watcher: growing files, temporary names, a second watcher, a refused report; installed program at sign-in | Scanned once when finished; window for blocked files only; report on the dashboard; refused report dropped |
| TC-33 | A new standard Windows account installs, uses and removes RAN Guard | No administrator prompt, no Python needed, watcher started at sign-in, nothing left after uninstall |
| TC-34 | Nmap on every TCP port of the laptop against the design; a test listener on 9999 | PASS after explaining the laptop's ports; the listener (and Discord, started later) reported as new |
| TC-35 | Wireshark during a sign-in on 8443 and a request to 8080 | 8443: TLS 1.3, no `password` in 5,976 packets; 8080: a redirect, with one cookie in clear (F-18, fixed) |
| TC-36 | Suricata live inside Nginx's network during three scripted scenarios; offline on the phase 1 captures | Each scenario raised its own rule; the cookie to 8080 and the port scan found in the captures; 8443 only TLS (EM-14) |
| TC-37 | The live alerts imported into the framework twice; the chain verified; names that are paths and damaged files | One finding SB-11 per group, nothing added the second time, chain intact, no traffic content in the chain |
| TC-38 | Links checked without opening them: four links on the command line, a sample sheet with ten kinds of link, a CSV, a damaged link part | ALLOW, WARN, BLOCK, BLOCK; SG-04 ×4 and SG-05 ×5 at their rows; counts only in the audit chain; no network used |
| TC-39 | RAN Guard 1.3.0 on seven link samples and the Check a link window | CLEAN, WARNING and BLOCKED as expected; a remote template blocked; the window never opens the link |
| TC-40 | Back up the lab, restore it into a scratch database twice (the second time with the runbook's `--clean --if-exists`), read the copy with the lab's keys; build an empty database from zero | Every table equal; chain intact; every record verified; the migrations run to the end (section 7.14) |

## 7. Scan results

### 7.1 Static analysis: Bandit

12,667 lines of the project's own code (25 Oct, RAN Guard, Suricata tools and the link check included): **0 medium or
high, 0 low**. 39 findings were reviewed and marked on their line with the reason (for example the seeded random generator
of the synthetic data, file names that look like passwords, RAN Guard starting Windows Defender by its
full path). A test fails if a new finding appears without a reviewed reason; it did so on 20 Oct (F-17).

### 7.2 Dependencies: pip-audit

The first scan found **F-10** (`cryptography` 46.0.7). After the upgrade: **0 known vulnerabilities** in
`backend/requirements.txt` (37 packages), `frontend/dashboard/requirements.txt` (36) and
`requirements-dev.txt` (83, with RAN Guard's oletools, yara-python and PyInstaller), and in the packages
installed in the running `api` (37) and `dashboard` (36) containers (20 Oct). The containers
are audited too because they can hold sub-dependency versions the files do not pin.

On 25 Oct the evaluation run found **F-20**: Pillow 12.3.0, which Streamlit brings into the dashboard image, had
37 published advisories, all fixed in 13.0.0, in the requirement file and in the running container alike.
Streamlit 1.65.0 did not accept Pillow 13, so the fix was Streamlit 1.66.1 (the first version that does) with
Pillow 13.0.0 pinned; pip-audit then found 0 known vulnerabilities and the dashboard tests passed. New
advisories appear every week, which is why the scan runs on every change (recommendation 5).

### 7.3 Secrets: gitleaks

The whole Git history (109 commits on 20 Oct) was scanned offline and redacted: **no secret found**. On 25 Oct
(122 commits) it reported two possible secrets: both were the same invented 16-digit import key
(`0123456789abcdef`) in `tests/test_ids_import.py`, a fingerprint used by the test, never a credential. It was
added to the allowlist with its reason, and the scan passed again. The allowlist
names only invented test values, and a test fails if an allowlist entry no longer matches anything.

### 7.4 Container hardening

All six containers (`api`, `dashboard`, `db`, `jobs`, `migrate`, `proxy`): read-only file systems with
small in-memory folders only where needed, all Linux capabilities dropped (the database and Nginx keep
only the five and four their official start-up scripts need), `no-new-privileges`, memory and process
limits, rotated logs; only Nginx publishes ports, on `127.0.0.1`. A seventh container, `antivirus`
(ClamAV, DC-53, 4 Nov), is set up the same way, keeping the five capabilities its start-up script needs; its
check on the laptop is TC-61. A live write attempt in the API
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

**Again on 25 Oct**, after RAN Guard's reports, the security findings with SB-11, the Blocked files page and
the link check had been added, the scan ran signed in as an **Auditor**, the role that may read the most
endpoints: **27 read endpoints, 0 high, 0 medium, 0 low.**

| Alert (informational) | URLs | Disposition |
|---|---|---|
| A client error response code was returned | 61 | The intended refusal of attack requests (4xx) |
| Sensitive information in URL | 2 | The `?username=` filter of `GET /audit/events` and `GET /security/events`, for Admins and Auditors: an account name is not a secret, and no password or token is ever sent in a URL. Reviewed and recorded in the scan tool |
| Re-examine cache-control directives | 11 | Every answer carries `Cache-Control: no-store`, set at Nginx, which forbids storing it at all. Reviewed and recorded in the scan tool |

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

### 7.10 RAN Guard: the file guard on the staff computers (EM-12)

`python -m tools.measure_guard` on the author's laptop, 20 Oct, RAN Guard 1.2.0, every check including
Windows Defender; nothing was reported to the framework during the measurement.

| File | Expected | Verdict | Reasons |
|---|---|---|---|
| `clean.xlsx` (generated) | CLEAN | CLEAN | - |
| `external_link.xlsx` | WARNING | WARNING | external_link |
| `embedded_object.xlsx` | WARNING | WARNING | embedded_object |
| `activex.xlsx` | WARNING | WARNING | activex |
| `dde_link.xlsx` | BLOCKED | BLOCKED | dde_link, external_link |
| `unc_link.xlsx` | BLOCKED | BLOCKED | unc_link |
| `excel4_macros.xlsx` | BLOCKED | BLOCKED | excel4_macros |
| Own harmless macro workbook (.xlsm) | blocked or warned | BLOCKED | macros |
| Damaged .xls | blocked or warned | BLOCKED | damaged_office |
| The department's dummy site sheet (993 sites) | CLEAN | CLEAN | - |
| A Word document (the project proposal) | CLEAN | CLEAN | - |

**Result: 8 of 8 risky files stopped (5 blocked, 3 warned), 0 of 3 clean files blocked or warned, every
verdict as expected: EM-12 met.** Scan time per file: median 0.02 s, longest 0.11 s (the macro workbook).
Earlier tests the same week also blocked a Windows program renamed to `.xlsx` (`disguised_program`) and
warned about a real program (`program`).

**End to end (TC-32).** With the installed program started at sign-in, the macro workbook copied into
Downloads was blocked at 14:29 and the DDE sample at 15:12; each time the RAN Guard window opened before
anyone opened the file and the report reached the audit chain and the Blocked files page
(`report sent=1 waiting=0 dropped=0`). In the DDE case Windows Defender found no known malware and the
project's own rule blocked the file: defence in depth. In the first run from Python (12:42 to 13:29) a
second watcher answered "already watching", and a clean Word document and a ZIP file downloaded with the
browser were scanned (CLEAN) without any window.

**Reports (TC-31).** 18 tests of `POST /guard/reports` and enrolment; on the laptop the computer enrolled
itself through `python -m guard.report enrol` without the token ever being shown, and its reports appear
as `guard:HussainDx3` events in the chain. The outbox kept four reports while the proxy was stopped and
sent them when it came back (`sent=4 waiting=0`).

**A new standard account (TC-33, 21 Oct).** On the same laptop, a new Windows account in the *Users*
group only (no administrator rights, no Python of its own) installed RAN Guard 1.2.0 without any
administrator prompt. The right-click scan and the watcher worked (DDE sample blocked at 14:17). After the
account signed out and in again, the watcher was started by Windows at 14:20:58 with nobody starting it and
blocked the macro sample at 14:21. The uninstaller removed the `Run` entry, the program folder and the log
folder (all three "not found" afterwards), so nothing is left that could be started in RAN Guard's name.
No SmartScreen warning appeared because the installer was copied locally, not downloaded: a downloaded,
unsigned installer would show one (recommendation 7). The test account and the copied files were deleted
afterwards.

**What the measurement does not show.** The samples were made for the rules, so EM-12 shows that RAN Guard
meets its specification, not how many real attacks it would stop. A new kind of malicious file that neither
the rules nor Defender know would pass; RAN Guard reduces that risk, it does not remove it.

### 7.11 Network: exposure and captures (EM-13, phase 1)

**Exposure (TC-34, 22 Oct).** `python -m tools.exposure_check` scans every TCP port of 127.0.0.1 with
Nmap and compares the result with the design:

| Group | Ports | Result |
|---|---|---|
| Project, must be open | 8443 (HTTPS), 8080 (redirect) | Open |
| Forbidden, must be closed | 5432 database, 8000 API, 8501 dashboard, 2375 Docker API without TLS | All closed |
| The laptop's own services, explained one by one and saved | 135 and 445 (Windows RPC and file sharing), 902 and 912 (VMware), 5040 and 7680 (Windows services), 9080 (audio program), 10603, 12665 and 26905 (game-clip recorder), 3655 and 40007 (Windows HTTP.sys, program not identified), later 6463 (Discord) | Known |
| Short-lived Windows ports (49152 and up) | 9 ports | Listed, not failed |

The check passed once every port was explained. A test listener opened on 127.0.0.1:9999 was reported as
NEW and failed the check, and so did Discord's port 6463, which opened after the list had been saved:
the check finds what nobody noticed. Several Windows ports listen on every network (`0.0.0.0` or `::`),
not only on the laptop; the Windows firewall is what stops other computers from reaching them.

**Captures (TC-35, 22 Oct).** Wireshark on the loopback adapter. During a sign-in to the dashboard on 8443
the connection used TLS 1.3, and the string `password` was in none of the 5,976 packets captured. A
request to `http://127.0.0.1:8080/dashboard/` was answered only with `301 Moved Permanently` to HTTPS, but
the request itself carried the dashboard's `_streamlit_xsrf` cookie in clear text: the browser sends a
cookie to every port of the host unless it is marked `Secure` (F-18). Nginx now marks every cookie from
the API and the dashboard `Secure` and `SameSite=Strict`, checked through Nginx
(`Set-Cookie: _streamlit_xsrf=…; Path=/; SameSite=Strict; Secure`). Browsers still send a Secure cookie
to `http://127.0.0.1`, because they treat the loopback address as trustworthy, so the lab cannot show the
last step; for a real host name they do not. The browser also keeps the 301 answer, so after the first
visit it goes to HTTPS without contacting port 8080 at all. HSTS is sent, but browsers ignore it for an IP
address.

**What the captures do not show.** Between Nginx and the API the traffic is plain HTTP inside Docker's
internal network, which Wireshark on the laptop does not see; phase 3 (Suricata) watches it.

### 7.12 Intrusion detection: Suricata (EM-14, phase 3)

**Where a sensor can see anything.** On 8443 everything is encrypted (TLS 1.3, the certificate included),
so a network sensor outside the lab sees only that a connection was made, exactly like an attacker.
Inside the lab, Nginx speaks plain HTTP to the API over Docker's internal network. `tools/ids_scan.py`
therefore runs Suricata in two ways: offline on the captures of phase 1, in a container with no network
and read-only inputs, and live, on demand, inside Nginx's own network (`--network container:<proxy>`),
after TLS, which is where a company places a sensor. Six rules were written for the lab
(`infra/suricata/ran-lab.rules`) and run next to the ET Open rules of the field:

| SID | Rule | Seen in |
|---|---|---|
| 9100001 | A sign-in sent to the plain HTTP port | Development test capture only (no such request on the laptop) |
| 9100002 | A cookie sent in clear text on the plain HTTP port | The 8080 capture of phase 1 (F-18, before the fix) |
| 9100003 | Five answers "Invalid username or password" to one client within a minute | Live scenario 1 |
| 9100004 | The API's documentation requested (`/docs`, `/openapi.json`) | Live scenario 2 |
| 9100005 | Twenty "not found" answers to one client within 30 seconds (path scan) | Live scenario 3 |
| 9100006 | Fifty refused connections to one client within 10 seconds (port scan) | The Nmap capture of phase 1 |

**Offline (22 Oct).** On the 8443 capture Suricata logged only TLS details and raised no alert. On the
8080 capture it raised 9100002. On the Nmap capture it raised 9100006 four times, and three of its own
stream events for a TCP connection from a port to itself. The first version of 9100006 counted
connection attempts (SYN) and raised a false alarm where no scan had run: on the loopback adapter every
program connects from 127.0.0.1, so the browser and the laptop's own programs added up to "fifty
attempts from one source". Revision 2 counts refused connections (RST), which a scan of closed ports
produces and normal programs do not; the false alarm was gone and the scan was still found.

**Live (22 Oct, TC-36).** With the sensor running, `python -m tools.lab_scenarios` sent six sign-ins with a
user name that does not exist, the two documentation requests and 25 paths that do not exist. Suricata
read the 33 HTTP requests between Nginx and the API and raised 9100003 once (one alert for each five
failures), 9100004 twice and 9100005 once, and nothing else of the lab's rules. In the same run it saw
32 TLS 1.3 connections from the laptop to Nginx without being able to read them: the same traffic,
encrypted outside and readable inside. In an earlier run the scenarios were sent twice within a minute;
Nginx answered five of the second six sign-ins with 429 before they reached the API, which is the rate
limit of F-05 at work. The behaviour analysis of the audit log raised nothing for these sign-ins
(F-19): the network saw what the application's detectors leave out, and the application never logs
documentation requests or 404 answers at all.

**Into the audit chain and the dashboard (25 Oct, TC-37).** `docker compose exec api python -m
app.ids_import live` read the live results inside the API container and wrote one `ids_alert` warning
per group of alerts to the audit chain (`alerts=4 groups=3 imported=3`, written as `system:ids`); the
behaviour analysis turned them into three findings of detector SB-11 (`new=3`), shown on the Security
page with the source Network (Suricata). The audit chain was verified intact afterwards. The events
hold the rule, the two addresses and the time only, never a payload, a cookie or a header.

**Tool fixes during the test.** Suricata 8 writes its results to the current folder when it reads a
file, so `-l` now names the output folder. In the first live test on Windows the window ignored Enter,
because the Docker commands shared the window's keyboard with the script; Docker now gets no keyboard,
and Ctrl+C also stops the sensor cleanly and still gives the report.

**EM-14 (every scripted lab scenario raises its alert): met.**

### 7.13 Links: checked without opening them (SR-18, phase 4)

The mentor's first point was that any link is checked before anyone opens it. The check
(`backend/quality/links.py`) reads the text of the link only; the system never fetches it, so it cannot be
used to reach internal addresses (server-side request forgery) or to tell an attacker that a link was
opened. Every test of the link check replaces the network functions with ones that fail the test.

| Link | Verdict | Why |
|---|---|---|
| `https://www.batelco.com` | ALLOW | Encrypted, a plain name |
| `http://192.0.2.10/admin` | WARN | Not encrypted, and an IP address instead of a name |
| `javascript:alert(1)` | BLOCK | Runs code instead of opening a page |
| `\\fileserver.lab.invalid\share\a.xlsx` | BLOCK | A network share: opening it can send the Windows sign-in hash |

(`python -m quality.links` on the laptop, 25 Oct.) Unknown schemes are blocked too (deny by default),
because attackers use the Windows program handlers most people have never heard of (`ms-msdt:`,
`search-ms:`). Look-alike names, `@` before the name, shorteners, numeric IP addresses, unusual ports and
very long links are warnings; the text is cleaned first as a browser cleans it.

**In a sheet (TC-38).** A sample sheet of ten sites, each with one kind of link (written in a cell, in a
`HYPERLINK` formula, attached to a cell), gave SG-04 for the four dangerous links and SG-05 for the five to
check, at their Excel rows, and nothing for the plain https link. The audit chain records only the counts
(`links_blocked=4 links_to_check=5`); a password inside a link is shown as `***`.

**In RAN Guard 1.3.0 (TC-39).** On the laptop, `python -m guard` gave CLEAN for a workbook with an https link
and an Internet shortcut to https, WARNING for a shortener, and BLOCKED for a `javascript:` link, a Word
document that loads its template from the internet when it opens ("loads content from
templates.lab.invalid as soon as it opens"), and an Internet shortcut to `search-ms:`. A template loaded
when the file opens needs no click and no macro (template injection, MITRE ATT&CK T1221), so it is blocked
whatever its address. The Check a link window in the Start menu showed `javascript:alert(1)` in red, a
`bit.ly` link in yellow and `https://www.batelco.com` in green, with its reasons, and has no Open button.

### 7.14 Backup and restore (TC-40, runbook section 7)

A backup is only worth something if it can be restored, and read back with the keys kept in the
`secrets` folder. The drill (`python -m tools.restore_drill`) saves the anchor file, makes the backup
(`pg_dump`), restores it into a scratch database next to the live one, compares every table, checks the
copy inside the API container with the lab's keys (`backend/app/restore_check.py`, which only reads),
restores it again with the runbook's own command, and builds an empty database from zero with the
migrations. The live database is only read, nothing is stopped, and both scratch databases are removed.

| Step (laptop, 25 Oct, 13:29) | Result |
|---|---|
| Backup | 6.7 MB, SHA-256 saved next to it and checked again before the restore; the anchor file saved first |
| Restore into `ran_restore_check` | No error; **29 of 29** tables equal to the lab (201,984 rows), by row count and a fingerprint of the content |
| Audit chain of the copy | Intact: 6,684 events, 357 anchors (178 from the anchor file saved with the backup) |
| Trusted records of the copy | **33,654 of 33,654** verified: every seal recomputed with the record key, every encrypted field decrypted with the data key |
| The runbook's restore (`--clean --if-exists`) over the copy | No error; 29 tables equal again |
| A new laptop: the migrations on an empty database | Ran to the end; the same 29 tables and schema version as the lab (F-22 fixed) |
| `git status` afterwards | No backup file listed (F-23 fixed) |

Preparing the drill found two problems. A first installation from an empty database (a test on PostgreSQL 16,
outside the lab) stopped at migration `0010`, because it encrypted the fields of today's list and the site fields
only come with `0014`; the laptop's database had been built step by step, so only a new laptop, or a
restore onto one, would have failed (F-22). The runbook's `backups` folder was not ignored by Git (F-23).
In the tests, a copy read with other keys fails on both the chain (`hash_mismatch` at the first event) and
every record (`tests/test_restore_drill.py`, 12 tests; also tried once against PostgreSQL 16 before the
laptop run).

## 8. Limitations of the testing

* **One tester, own lab:** no independent penetration test was carried out.
* **ZAP covered the read endpoints only** (as a RAN Engineer on 11 Oct and as an Auditor on 25 Oct). Write endpoints were left out so the scan would not fill the
  database; they are covered by the input-validation, upload, correction and publication tests.
* **The dashboard** was checked with tests of its script policy and in a browser, not with ZAP.
* **Denial of service** was tested only through the rate and size limits, not with load tests.
* **Lab certificate** is self-signed; a company CA certificate is needed in production.
* **Synthetic data:** the results show that the controls work as specified, not how the anomaly
  thresholds would perform on real Batelco data.
* **RAN Guard on one computer:** tested on the author's laptop, as the author and as a new standard
  account (TC-33); a fresh Windows installation (a virtual machine) was not tested. Harmless samples
  only, so no real attack was tried.
* **A per-user install** can be changed or switched off by its own user (T-50); accepted for the lab.
* **Intrusion detection on demand only:** the sensor runs while it is started, not all the time. Behind
  the proxy every client has Nginx's address, so the rules count all users together, and the live
  sensor keeps Docker's default capabilities (the lab's services drop them all). ET Open was run but
  not tuned for the lab.
* **The link check reads text only:** it cannot know where a shortener really leads, or that a new
  phishing name is bad until it is on the block list, which is kept by hand. Links written as plain
  text in an Office file are checked by the sheet check but not by RAN Guard (it checks what can be
  clicked).
* **Restore into a scratch database on the same PostgreSQL:** not onto a second laptop, and not over the
  running lab, on purpose (a restore replaces every table). The drill proves the backup, the keys, the
  restore command and a first installation; the stop and start around a real restore follow the runbook.
* **Network tests on the loopback address only:** browsers treat 127.0.0.1 as trustworthy (F-18) and
  ignore HSTS for an IP address, so a deployment on a real host name must be tested again.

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
7. Deploy RAN Guard per machine through the company's software distribution, so only administrators can
   change it, sign `RAN Guard.exe` with the company's code-signing certificate, turn it on for Office, PDF
   and ZIP files by policy instead of by each user, and send its blocked-file events to the SIEM as well.
8. Serve the system under a real host name with a company certificate, so HSTS and Secure cookies take
   full effect, and repeat the exposure check (`python -m tools.exposure_check`) after every change.
9. Run the network sensor all the time where TLS ends, send its alerts to the company's SIEM, give it
   only the capabilities it needs, and let it see the client's address (from `X-Forwarded-For`, or a
   sensor in front of the proxy), so a rule can count one client instead of all of them together (F-19).
10. Fill the link block list from the company's phishing reports and threat intelligence, and keep a
    DNS or proxy filter on the network as well: the text check is the first look, not the only one.
11. Back up the server automatically, encrypted and to another place, keep the keys of every backup still
    kept, and run the restore drill there before go-live and after every update.
12. Give *Check a file* its own scanner container, without the API's keys, database or network, and an
    antivirus engine kept up to date there. In part, 4 Nov: ClamAV 1.5.4 now scans every checked file in a
    container of its own, without keys, database or lab data, updated four times a day (DC-53, T-62; ⏳ TC-61 on
    the laptop); RAN Guard's own checks still run in the API container, and *Check a sheet* and the month's
    upload are not scanned by ClamAV yet. In production, use the company's own antivirus engine there.
13. Read the server's own log after every load or security scan, not only the tool's verdict: the ZAP
    scan of 3 Nov passed while the API was failing requests and losing audit events (F-36).

## 10. How to reproduce

```powershell
docker compose up --build -d
docker compose exec api python -m app.db_checks          # 47 database privilege checks
.venv\Scripts\python -m pytest -q                         # all automated tests
.venv\Scripts\python -m tools.security_scan               # Bandit, pip-audit, containers, gitleaks
.venv\Scripts\python -m tools.security_scan --zap         # adds OWASP ZAP (about 10 minutes, signed in)
.venv\Scripts\python -m tools.evaluate                    # every figure, written to reports/evaluation.md
.venv\Scripts\python -m tools.measure_guard --stop <risky files> --clean <clean files>   # EM-12 (Windows)
.venv\Scripts\python -m tools.exposure_check              # EM-13: open ports against the design (Nmap)
.venv\Scripts\python -m tools.ids_scan data\captures\<capture>.pcapng   # Suricata on a saved capture
.venv\Scripts\python -m tools.ids_scan --live              # EM-14: the sensor; meanwhile, in a second window:
.venv\Scripts\python -m tools.lab_scenarios                # the three scenarios (then Enter in the first window)
.venv\Scripts\python -m quality.links "<link>"              # one link's verdict, never opened
.venv\Scripts\python -m tools.make_link_samples            # link test files in data\samples\links (outside Git)
.venv\Scripts\python -m tools.behaviour_ml                 # Isolation Forest beside the rules (phase 5)
.venv\Scripts\python -m tools.restore_drill               # TC-40: backup, restore into a scratch database, read back
```

---

*AI assistance: this report was compiled with Claude from the project's test results, scan output,
threat model and worklog. The tests were run and the results checked by the author.*

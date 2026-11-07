# Practical cyber-security tools: plan

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Version** | 1.4, 25 October 2026 (phases 4 and 5 done: the link check and machine learning beside the rules; every phase of the core done) · 1.3, 25 October 2026 (phase 3 done: Suricata on the captures and live, alerts in the audit chain and on the dashboard; F-19 found; dates from phase 4 moved by one day) · 1.2, 22 October 2026 (phase 1 done; F-18 found with Wireshark) · 1.1, 20 October 2026 (phase 2 built as RAN Guard; status and dates updated) · 1.0, 18 October 2026 |
| **Source** | Recommendation of the industry mentor, Mr Mohammed Shehzad (October 2026); tools approved by him on 18 October 2026 |
| **Decision** | DC-25 in `design_spec.md` (section 9) |
| **Status** | Phase 0 (set-up) done 18 Oct. **Phase 2 (file guard) done 20 Oct**, built as RAN Guard on the staff computers (section 4, "As built"; DC-27, DC-28), EM-12 met. **Phase 1 (network exposure) done 22 Oct** (EM-13; F-18 found and fixed). **Phase 3 (intrusion detection) done 22 and 25 Oct** (EM-14; DC-29; F-19 found). **Phases 4 (link check) and 5 (machine learning) done 25 Oct** (DC-30, DC-31; SR-18 done). The core of every phase is done; the extensions until 12 November (section 6) |

## 1. What the mentor asked

1. **Scan before opening:** any file (for example an Excel workbook) is scanned before it is opened, and any
   link is checked before it is opened.
2. **Practical tools:** use the established tools of the field, not only code written with AI help.
3. **Networking and cyber security together:** the student studied both, so the work should combine them,
   hands-on.

## 2. Scope

The idea of the project does not change: it protects the RAN data. The framework so far protects the data
**inside** the system (rules, four-eyes, seals, encryption, audit chain). The new work adds defence in depth at
the two edges it did not cover yet:

* the **network** around the system: what is exposed, what crosses it, and alerts from it;
* the **files and links** that enter the system: they are scanned before anything opens them.

Ground rules:

* **Defensive only, in the local lab only** (`127.0.0.1` on the student's laptop). The company network is never
  scanned or captured.
* **No offensive frameworks** (Kali Linux, Metasploit): the defensive tools below cover what the project needs.
* **No real malware.** Test samples are the EICAR anti-malware test file (harmless, detected by every scanner)
  and a harmless macro written by the student.
* **The student does at least 80% of the practical work:** he runs the tools and writes the code, rules and
  tests; Claude explains, gives the steps and reviews (`docs/worklog.md` records the AI assistance).

## 3. Tools (installed and checked 18 October 2026, versions pinned)

| Tool | Version | Where | Used for | Phase |
|---|---|---|---|---|
| Nmap (with Npcap 1.89) | 7.992 | Windows program | Which ports of the laptop are open, and what answers on them | 1 |
| Wireshark | 4.6.9 | Windows program | Capture the lab traffic and show what an observer of the network can see | 1, 3 |
| ClamAV | 1.5.4 (signatures 28151) | Docker image `clamav/clamav:1.5.4-debian` | Anti-malware signatures for every uploaded file | 2 |
| oletools | 0.60.2 | Python (`.venv`) | Macros, DDE and external links inside Office files | 2 |
| yara-python | 4.5.4 | Python (`.venv`) | The student's own detection rules for workbook content | 2 |
| Suricata | 8.0.7 | Docker image `jasonish/suricata:8.0.7` | Intrusion detection on the lab traffic | 3 |
| scikit-learn | 1.9.1 | Python (`.venv`) | Isolation Forest, compared with the existing rules | 5 |

Image digests as pulled (the "fingerprint" of each image, checked by Docker):

* `clamav/clamav:1.5.4-debian`: `sha256:9a96980b265cb2b51a20bdcca921dc80aa55ed0e56cdfb076198ee27a9171927`
* `jasonish/suricata:8.0.7`: `sha256:bf4bea5b45d9c10265a3ee6628e2ec8930b9d1fb7caf9d1afb63af413b9cbb26`

The link check (phase 4) needs no new tool: it is written in Python.

## 4. Phases

### Phase 1: network exposure check (Nmap, Wireshark), 19 to 20 October

**Goal:** show with network tools what the design claims (SR-08, DC-12, T-06): only the proxy is reachable, and
nothing readable crosses the network.

| Step | What the student does | Expected result |
|---|---|---|
| 1.1 | Nmap scan of `127.0.0.1` on the project ports | 8443 (HTTPS) and 8080 (redirect) open; 5432 (PostgreSQL), 8000 (API) and 8501 (dashboard) closed from the laptop |
| 1.2 | Nmap service detection on 8443 and 8080 | TLS on 8443; Nginx without a version number (`server_tokens off`, F-03) |
| 1.3 | Full port scan of `127.0.0.1`, each open port explained | Every open port belongs either to the project (8443, 8080) or to a named Windows or Docker service |
| 1.4 | Wireshark on the loopback adapter during a sign-in through 8443 | Only TLS records: no username, password or token visible |
| 1.5 | Wireshark on a request to 8080 | Only a redirect to HTTPS; no credentials ever sent in clear |
| 1.6 | A small script that runs Nmap and compares the open ports with the expected list | Fails if a new port appears: the exposure check can be repeated after every change |

**Evidence:** Nmap reports and screenshots in `docs/evidence/`; captures in `data/captures/` (outside Git).

**As built (22 October).** Steps 1.1 to 1.6 done. The repeatable check is `python -m tools.exposure_check`:
every TCP port of 127.0.0.1, compared with the project's ports (8443, 8080 open), the forbidden ones
(5432, 8000, 8501 and Docker's 2375 closed) and the laptop's own ports, each explained once and saved in
`data/exposure_baseline.json`. It caught a test listener and a program started later (Discord). Wireshark
showed only TLS 1.3 on 8443 (no `password` in 5,976 packets), and on 8080 a redirect, but with the
dashboard's cookie in clear text: finding F-18, fixed the same day with `Secure` and `SameSite=Strict` on
every cookie (`security_test_report.md`, section 7.11).

### Phase 2: file guard, scan before opening, 20 to 22 October

**Goal:** no uploaded file is opened by the system before it has been scanned (mentor's point 1; T-11, SR-10).
Applies to the two upload points, `POST /datasets/upload` and `POST /sheets/check`, and to the laptop tools that
read a sheet.

| Layer | What it checks | Built by the student |
|---|---|---|
| 1. Type by content | The file is what its name says (already built: an .xlsx must be a ZIP workbook with no macro part, a .csv UTF-8 text) | kept |
| 2. ClamAV | Known malware signatures. New container `av` (clamd) on an internal network, no published port, read-only | the small client that sends the file to clamd over TCP (its INSTREAM protocol): networking and security together |
| 3. oletools | VBA and Excel 4.0 macros, DDE, external links, embedded objects | the function that calls it and turns the result into a verdict |
| 4. YARA | Own rules for risky workbook content: Excel 4.0 macro sheets, DDE formulas, external-link and embedded-object parts, an executable hidden inside the package | the rules and their test files |
| 5. Verdict | Clean: processing continues. Blocked: the request is refused with a generic message, the file is kept in a quarantine volume under its SHA-256 (never opened by the system), a `file_blocked` event is written to the audit chain (hash, engine, rule, never the content) and an alert appears on the dashboard | the decision code, the audit event and the tests |

**Laptop helper (the mentor's "double-click" example):** a "Scan and open" entry in the Windows *Send to* menu
runs the same checks on a file and opens it only when it is clean. Windows' default file associations are not
changed.

**Tests:** EICAR blocked by ClamAV; a workbook with the student's harmless macro blocked by oletools; each YARA
rule caught by its own test file; the department's dummy sheet accepted; time and memory of a scan measured.
Windows Defender itself removes an EICAR file saved on the laptop, which is expected: the tests build the sample
in memory inside the container.

**Open design questions:** how ClamAV gets new signatures (a newer pinned image, or `freshclam` on a network
with internet access), and the memory limit of the `av` container (measured in this phase).

**As built (19 and 20 October): RAN Guard.** The file guard was built where the mentor's example happens,
on the staff computer, as a Windows program with an installer (DC-27, DC-28 in `design_spec.md`):

| Planned | As built | Why |
|---|---|---|
| ClamAV container in front of the two upload points | RAN Guard on the computer uses **Windows Defender**, already on every company computer and updated daily; the upload points keep their type, macro and size checks; ClamAV deferred, then built on 4 Nov for *Check a file* in a container of its own, updated four times a day (DC-53; the two upload points still planned) | The harm is done when a file is opened on a computer, before the framework sees it; no signatures of our own to keep up to date |
| oletools | Built: any VBA macro blocked, a damaged Office file blocked (fail closed) | Company policy: no macros |
| YARA rules for risky workbook content | Built: six rules (`backend/guard/rules/workbook.yar`) on the file and on every part unpacked, with limits against zip bombs | Covers what oletools and Defender do not: DDE links, Excel 4.0 macro sheets, links to network shares |
| "Scan and open" in the *Send to* menu; default file associations not changed | "Scan with RAN Guard" in the right-click menu; on a double-click once the user turns RAN Guard on in Default apps (Windows lets only the user change defaults); a **Downloads watcher** that scans every finished download | A warning before the double-click; nothing changed behind the user's back |
| Quarantine volume, dashboard alert | A blocked file is never opened by RAN Guard and is left where it is (RAN Guard never moves or deletes a user's file); every blocked or suspicious file is **reported to the audit chain** and listed on the dashboard's **Blocked files** page (DC-26) | One place where the company sees what was blocked on every computer, without collecting file names |

Measured on 20 October with `python -m tools.measure_guard`: 8 of 8 risky test files stopped, 0 of 3 clean
files blocked (EM-12 met; `security_test_report.md`, section 7.10). On 21 October a new standard Windows
account installed it without administrator rights, it started by itself at sign-in and the uninstaller left
nothing behind (TC-33).

### Phase 3: intrusion detection (Suricata), 22 and 25 October

**Goal:** alerts from the network appear next to the alerts from the audit log, so one page shows both (a small
SIEM view).

1. **Offline first:** Suricata reads the Wireshark captures of phase 1 (`-r`). On 8443 it sees only TLS details,
   which shows why encryption hides the content from an attacker and from an IDS alike.
2. **Where the content is visible:** between the proxy and the API the traffic is plain HTTP inside the Docker
   network. A lab-only Compose profile starts Suricata in the proxy's network namespace, on demand only (it needs
   the `NET_RAW` capability, which the normal services do not get).
3. **Own rules** for lab scenarios run by the student: a sign-in sent to port 8080, many failed sign-ins in a
   short time, requests to `/docs` or `/openapi.json`, scanning of many paths.
4. **Into the dashboard:** Suricata's `eve.json` alerts are imported as security findings (source `ids`).

**As built (22 and 25 October).** All four steps done (DC-29 in `design_spec.md`):

| Planned | As built | Why |
|---|---|---|
| Suricata on the phase 1 captures | `python -m tools.ids_scan <capture>`: Suricata 8.0.7 in Docker with no network and read-only inputs, ET Open (`--update`) and the lab's rules | The analysis of a capture never needs the network |
| A lab-only Compose profile, in the proxy's network | `python -m tools.ids_scan --live`: started on demand inside Nginx's network, `NET_ADMIN`, no published port; stopped with Enter or Ctrl+C, then the report | A command was enough, and it keeps the sensor out of `docker compose up` |
| Own rules for four lab scenarios | Six rules (`infra/suricata/ran-lab.rules`): the four planned, plus a cookie in clear on 8080 (F-18) and a port scan; `python -m tools.lab_scenarios` runs three of them against the lab only | The scripted run uses HTTPS only, so the rule for a sign-in sent to 8080 was checked on a test capture; the cookie and the port scan were found in the phase 1 captures |
| Alerts imported as findings (source `ids`) | `docker compose exec api python -m app.ids_import <name>` (automatic after `--live`): each group of alerts becomes an `ids_alert` event in the audit chain and a finding of the new detector SB-11; the Security page shows the source (Network or Audit log) | Evidence in the same tamper-evident chain, no new endpoint and no password |

Every scripted scenario raised its own rule (EM-14 met; `security_test_report.md`, section 7.12). The network
also caught what the application's detectors leave out: password guessing with a user name that does not
exist (F-19), documentation requests and a path scan, which the audit log never records.

### Phase 4: link check, 25 October (done)

**Goal:** a link found in the data is checked before anyone opens it (mentor's point 1).

* **Where links come from:** hyperlinks and `HYPERLINK` formulas in uploaded workbooks, links in free-text fields,
  and the laptop helper ("check this link").
* **Checks, without opening the link** (the system never fetches it, so it cannot be used to reach internal
  addresses): only `https` (and `http` with a warning); `file:`, `javascript:`, `data:` and `\\server\share` links
  refused (a UNC link can leak the Windows sign-in hash); an IP address instead of a name, look-alike
  (`xn--`) domains, a user name before `@`, link shorteners and very long links flagged; a local block list
  downloaded by hand and versioned.
* **Verdict:** allow, warn or block; logged in the audit chain; shown in the sheet report.

**As built (25 October).** `backend/quality/links.py` (DC-30), used in three places:

| Planned | As built |
|---|---|
| Links in uploaded workbooks | The sheet check (`POST /sheets/check`, the dashboard's Check a sheet): links written in cells, `HYPERLINK` targets and links attached to cells; rules SG-04 (must not be opened) and SG-05 (check before opening); the counts in the audit chain |
| The laptop helper ("check this link") | RAN Guard 1.3.0: the links in every part of an Office file and in Internet shortcuts, with a remote template blocked because it loads by itself (T1221); and a Check a link window in the Start menu |
| Only https; `file:`, `javascript:`, `data:` and shares refused | Deny by default: only https, http (warned) and mailto; every other scheme blocked, the Windows program handlers included |
| A local block list | `backend/quality/link_blocklist.txt`, kept by hand and versioned (one reserved test name today) |
| Links in free-text fields of the RAN data | Not built: the six RAN files hold no free text that is opened as a link |

Measured on 25 October (TC-38, TC-39): four command-line verdicts as expected; in the sample sheet four links
blocked and five to check; seven of seven RAN Guard samples with their expected verdict (`security_test_report.md`,
section 7.13).

### Phase 5: machine learning (scikit-learn), 25 October (done)

**Goal:** compare a learned detector with the hand-written rules (AN-01..08, SB-01..10).

* Isolation Forest on behaviour features per user and hour from the audit log (events, failed sign-ins, exports,
  sites read, out-of-hours activity), with a fixed random seed.
* Measured on the seeded scenarios: what it finds that the rules miss, and its false alarms.
* Result in `docs/evaluation.md`; the rules stay the control of record.

**As built (25 October).** `tools/behaviour_ml.py` (DC-31): an Isolation Forest (300 trees, fixed seed) on
312 user-hours of the simulated month, seven counts each (sites read are not in the audit log, so they are not a
feature). Two scenarios were planted just below the rules' thresholds. At 2% of user-hours flagged the forest found
all six scenarios, the two the rules miss by design included, with no false alarm, and the same with five seeds; at
1% it missed two attacks, at 3% it raised three false alarms. The 2% was chosen knowing the answer, so the
result is the forest at its best; the rules stay the control of record (`docs/evaluation.md`, section 4, EM-09).

## 5. Proposed requirements and metrics

| ID | Requirement or metric | Phase |
|---|---|---|
| SR-17 | Every uploaded file is scanned (ClamAV, oletools, YARA) before it is opened; a blocked file is quarantined and logged | 2 |
| SR-18 | Links in the data are checked without being opened; dangerous schemes refused | 4 |
| SR-19 | The network exposure matches the design and is re-checked after changes; network alerts reach the dashboard | 1, 3 |
| EM-12 | File guard: 100% of the test samples blocked, 0 clean test files blocked | 2 |
| EM-13 | Exposure: only 8443 and 8080 reachable; no credential visible in any capture | 1 |
| EM-14 | IDS: every scripted lab scenario raises its alert | 3 |

New threats for `threat_model.md`, added as each phase is built: T-44 malicious workbook content, T-45
dangerous or look-alike link, T-46 unexpected exposed service, T-47 network attack not visible in the
application logs.

**Status on 25 October:** SR-17 done on the staff computers, SR-18 done (links checked without opening them,
in sheets, Office files, Internet shortcuts and the Check a link window), SR-19 done; EM-12, EM-13 and EM-14 met,
and the machine-learning result reported under EM-09. T-44 to T-51 are in the threat model (version 0.30).

## 6. Timeline: the core in one week, the extensions after

The aim is to finish the **core** of every phase in one week: it works, it is tested and its evidence is saved.
The **extensions** make it complete and are done in the following weeks. If the week runs late, phase 5 moves
first, because the rules remain the control of record.

| Phase | Core (19 to 26 October) | Extension (27 October to 12 November) |
|---|---|---|
| 1 | Steps 1.1 to 1.5: Nmap scans, Wireshark captures, evidence | 1.6 the repeatable exposure check |
| 2 | ClamAV, oletools and YARA in front of both upload points; blocked files refused and logged; tests with EICAR, the harmless macro and the dummy sheet | Quarantine volume, dashboard alert, the "Scan and open" helper, signature updates, memory measurement |
| 3 | Suricata on the phase 1 captures with the ET Open rules and the student's own rules | The lab-only live profile; alerts imported as security findings on the dashboard |
| 4 | The link checks (schemes, IP addresses, look-alikes, `@`, length) with tests, used by the sheet check | Local block list; the laptop helper for links |
| 5 | Isolation Forest on behaviour features with a fixed seed; comparison with the rules on the seeded scenarios | Result written into `evaluation.md` |
| All | | SR-17 to SR-19, EM-12 to EM-14 and T-44 to T-47 written into the threat model, the security test report and the evaluation |

| Date | Item |
|---|---|
| 18 Oct | Phase 0: approval and set-up (done) |
| 19 Oct | Phase 1 started (Nmap); phase 2: RAN Guard engine, window, right-click and double-click (done) |
| 20 Oct | Phase 2 finished: RAN Guard.exe and installer, reports to the dashboard, Downloads watcher, content rules; EM-12 met (done) |
| 21 Oct | Meeting with Ms Narjis (back end and RAN Guard; moved from 22 Oct); thesis Chapter 1 |
| 22 Oct | Phase 1 finished: Wireshark captures (F-18 found and fixed) and the repeatable exposure check (done); phase 3: Suricata on the captures and live, the three lab scenarios (done) |
| 23 to 24 Oct | Weekend (rest) |
| 25 Oct | Phase 3 finished: alerts in the audit chain and on the dashboard; phase 4, the link check; phase 5, machine learning beside the rules; the dependency scan found F-20, fixed (all done) |
| 26 Oct to 12 Nov | Extensions |
| 31 Oct | Reflection 3 |
| about 1 Nov | Usability session (EM-11) |
| 14 Nov | Reflection 4 |
| 28 Nov | Reflection 5 |
| 1 to 5 Dec | Employability skills |
| 19 Dec | Thesis |
| 30 Dec | Demo and poster |

---

*AI assistance: this plan was drafted with Claude from the mentor's recommendation and the current design, and
reviewed by the author. The practical work of each phase is done by the author.*

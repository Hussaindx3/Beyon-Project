# Running the prototype on real data inside Batelco

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`) |
| **Version** | 1.2 draft, 25 October 2026 (gap 6: backup and restore practised in the lab) · 1.1, 25 October 2026 (RAN Guard, the network tools, the link block list) · 1.0, 13 October 2026 |
| **For** | Batelco (Beyon) staff who may decide to try the prototype on real RAN data after the project |

**Status.** This is a prototype. It was built and evaluated on **synthetic data only**, in a lab on one
laptop, and was never connected to a Batelco system. The student does not receive, store or process
real data at any point (proposal, scope). This guide lists what Batelco would have to decide and change
before real data goes in. It is not an approval to do so.

## 1. Approvals first

| Who | Approves |
|---|---|
| Owner of the RAN site data | Which data, which fields, for what purpose and for how long |
| Information security | Hosting, the gaps in section 3, a security test on the target environment, and any network scan, capture or intrusion detection on a company network |
| Data protection (PDPL) | Landlord names and phones and any other personal data: purpose, minimisation, retention |
| IT operations | The server, backups, monitoring and who operates it |

## 2. Where it may run

* A Batelco-managed server or virtual machine on the internal network, with disk encryption, patched,
  and with access limited to its operators. Never a personal laptop.
* No internet access needed; only the internal users' network reaches Nginx.
* A **new deployment** from the repository: new volumes, new keys, no lab data and no lab accounts.

## 3. Gaps to close before real data

| # | Gap in the prototype | What to do |
|---|---|---|
| 1 | Self-signed lab certificate (`app.make_cert`) | A certificate from the company's certificate authority, installed in `secrets` |
| 2 | Keys and passwords made on a laptop | Generate new ones on the server; keep them in the company's secret store or a locked folder; offline backup held by two named people |
| 3 | Accounts with passwords only | Personal accounts only, no shared ones; add single sign-on or a second factor (out of the project's scope) |
| 4 | Alerts stay in the log (finding F-13) | Forward ERROR and WARNING security events to the company's monitoring or SIEM |
| 5 | The upload points check type, macros and size, not malware (ClamAV deferred, DC-27; since 4 Nov ClamAV scans *Check a file* only, DC-53) | Scan every file with the company's antivirus before it reaches the upload or the sheet check; RAN Guard covers the staff computers |
| 6 | Backup and restore practised in the lab only, by hand once a month (`tools.restore_drill`, TC-40) | Schedule backups on the server, encrypted and off the server; run the drill there before go-live and after every update; keep the keys of every backup still kept |
| 7 | Interactive `/docs` page | Keep `ENABLE_DOCS=false` (the default) on the server |
| 8 | Synthetic data and demo tools in the repository | Do not run the generator, the drift tool or the importer's test folders on the server |
| 9 | Rate limits and sizes tuned for a lab | Review them with real file sizes and user numbers |
| 10 | Retention not defined | Decide how long uploads in `staging`, exports and audit events are kept |
| 11 | Tested on synthetic data only | Repeat the security tests (`tools.security_scan`, ZAP) on the target environment and review the rules with the data owner |
| 12 | RAN Guard is installed per user and not signed | Install it per machine through the company's software distribution and sign it with the company's code-signing certificate |
| 13 | The link block list holds one test name | Fill it from the company's phishing reports, and keep the company's DNS or proxy filtering as well |
| 14 | The Suricata sensor runs only when started, and sees Nginx as the client | A permanent sensor where TLS ends, approved by Information security, with its alerts sent to the SIEM |

## 4. A first real run, step by step

1. **Check, store nothing.** Use the Site Sheet Checker on a department's sheet (`POST /sheets/check` or the
   dashboard page). Nothing is stored; send the Review list to the data owner (data-governance
   recommendations, section 2).
2. **Export the six tables from the source systems** in the format of the data dictionary
   (`docs/data_dictionary.md`). Do **not** use `tools.import_site_list` for real data: it invents the
   sectors, cells, equipment and links that a site sheet does not contain, which is right for a test
   and wrong for a real inventory.
3. **Upload and validate** (`POST /datasets/upload`, `POST /validation/runs`). Review the issues with the
   owners before changing anything.
4. **Correct through four-eyes** (`POST /corrections`, approved by a second RAN Engineer), with a source
   for every change.
5. **Publish** a corrected run. Records with blocking issues are held back with their reason.
6. **Verify** as an Auditor: `POST /integrity/verify` and `POST /audit/verify-chain`.
7. **Every month:** upload the new export, run anomaly detection, triage every finding, publish.

## 5. Never

* Copy real data to a laptop, Git, e-mail, chat, cloud storage or a screenshot.
* Reuse the lab's keys, passwords, accounts or database.
* Turn off a control (four-eyes, masking, limits, logging) to make something pass.
* Delete an account or an audit event; disable the account instead.
* Run `docker compose down -v` on the server.
* Scan, capture or monitor a company network without the written approval of Information security.

## 6. When the trial ends

Export what the data owner wants to keep, in line with the retention decision; then remove the
volumes, destroy the keys and the backups that are no longer required, and keep the audit evidence for
as long as the security policy says.

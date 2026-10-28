# D12 Handover package

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.4 draft, 28 October 2026 (web access through Cloudflare for invited e-mails: `web_access.md`) · 1.3, 25 October 2026 (access for invited devices through a private tailnet: `remote_access.md`) · 1.2, 25 October 2026 (backup and restore practised with `tools.restore_drill`, TC-40) · 1.1, 25 October 2026 (the mentor's cyber-tools plan built: RAN Guard, the network checks, the link check) · 1.0, 13 October 2026 (to be completed by the final submission) |
| **Acceptance criterion** | Source code, deployment runbook, rule catalogue, data-governance recommendations and a guide for running the prototype internally on real data (proposal, D12) |

## What is in the package

| Item | Where | Status |
|---|---|---|
| Source code | The private GitHub repository (this repository); `README.md` explains every feature | Done |
| Deployment and operations runbook | [`runbook.md`](runbook.md): the lab, backup and restore, RAN Guard, the network checks, access for invited devices, web access | Draft 1.4 |
| Access for invited devices | [`remote_access.md`](remote_access.md): Tailscale (tailnet only), the tailnet policy, inviting a person, RAN Guard on their computer; `tools/remote_access_check.py`, `tools/enrol_device.py` | Draft 1.0 |
| Web access for invited e-mails | [`web_access.md`](web_access.md): Cloudflare Tunnel and Access in front of the lab, the tunnel's own Nginx door, daily use, inviting and removing a person, the stop switch | Draft 1.0 (approval asked 28 Oct) |
| Backup and restore drill | `tools/restore_drill.py` with `backend/app/restore_check.py`: a backup restored into a scratch database and read back with the lab's keys; a new database built from zero | Done (TC-40, 25 Oct) |
| RAN Guard (staff computers) | Source in `backend/guard`; installer built with `packaging\build_installer.bat` (version 1.3.1) | Done |
| Network checks | `tools/exposure_check.py` (Nmap), `tools/ids_scan.py` and `infra/suricata/ran-lab.rules` (Suricata), `tools/lab_scenarios.py` | Done |
| User manual | [`docs/user_manual.md`](../user_manual.md): every page by role, RAN Guard and Check a link | Draft 1.1 |
| Rule catalogues | `backend/quality/rule_catalogue.yaml` (VR-01 to VR-14), `backend/quality/sheet_rules.yaml` (SH-01 to SH-15, SG-01 to SG-05), `backend/quality/link_blocklist.txt` (the link block list), `backend/quality/anomaly_catalogue.yaml` (AN-01 to AN-08), `backend/app/behaviour_rules.yaml` (SB-01 to SB-11), `infra/suricata/ran-lab.rules` (Suricata, SIDs 9100001 to 9100006) | Done |
| Data-governance recommendations | [`data_governance.md`](data_governance.md) | Draft 1.0 |
| Guide for real data inside Batelco | [`real_data_guide.md`](real_data_guide.md) | Draft 1.2 |

## Related documents

| Document | What it gives the next owner |
|---|---|
| `docs/data_dictionary.md` | The agreed format of the six RAN tables |
| `docs/threat_model.md` | Threats, findings, security requirements and residual risks |
| `docs/design_spec.md` | Database roles, API contract, RBAC matrix, design decisions (DC-1 to DC-43) |
| `docs/security_test_report.md` | Every security test, scan and finding, with the incident record of F-13 |
| `docs/evaluation.md` | EM-01 to EM-11 against their targets, the machine-learning comparison and the answers to RQ1 to RQ5 (EM-12 to EM-14: `security_test_report.md`) |
| `docs/cyber_tools_plan.md` | The mentor's recommendation and how each phase was built |
| `docs/uat_plan.md` | How RAN engineers rate the findings (EM-11); its printable pack `docs/uat_pack.html` and `tools/make_uat_files.py` |
| `docs/worklog.md` | What was done each day, the problems met and the AI assistance used |

## Still to do before the final submission

* Review the drafts with the industry supervisor and record the feedback in the documents.
* Add the results of the session with RAN engineers (EM-11).

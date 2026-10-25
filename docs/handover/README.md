# D12 Handover package

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.1 draft, 25 October 2026 (the mentor's cyber-tools plan built: RAN Guard, the network checks, the link check) · 1.0, 13 October 2026 (to be completed by the final submission) |
| **Acceptance criterion** | Source code, deployment runbook, rule catalogue, data-governance recommendations and a guide for running the prototype internally on real data (proposal, D12) |

## What is in the package

| Item | Where | Status |
|---|---|---|
| Source code | The private GitHub repository (this repository); `README.md` explains every feature | Done |
| Deployment and operations runbook | [`runbook.md`](runbook.md): the lab, RAN Guard, the network checks | Draft 1.1 |
| RAN Guard (staff computers) | Source in `backend/guard`; installer built with `packaging\build_installer.bat` (version 1.3.0) | Done |
| Network checks | `tools/exposure_check.py` (Nmap), `tools/ids_scan.py` and `infra/suricata/ran-lab.rules` (Suricata), `tools/lab_scenarios.py` | Done |
| User manual | [`docs/user_manual.md`](../user_manual.md): every page by role, RAN Guard and Check a link | Draft 1.0 |
| Rule catalogues | `backend/quality/rule_catalogue.yaml` (VR-01 to VR-14), `backend/quality/sheet_rules.yaml` (SH-01 to SH-15, SG-01 to SG-05), `backend/quality/link_blocklist.txt` (the link block list), `backend/quality/anomaly_catalogue.yaml` (AN-01 to AN-08), `backend/app/behaviour_rules.yaml` (SB-01 to SB-11), `infra/suricata/ran-lab.rules` (Suricata, SIDs 9100001 to 9100006) | Done |
| Data-governance recommendations | [`data_governance.md`](data_governance.md) | Draft 1.0 |
| Guide for real data inside Batelco | [`real_data_guide.md`](real_data_guide.md) | Draft 1.0 |

## Related documents

| Document | What it gives the next owner |
|---|---|
| `docs/data_dictionary.md` | The agreed format of the six RAN tables |
| `docs/threat_model.md` | Threats, findings, security requirements and residual risks |
| `docs/design_spec.md` | Database roles, API contract, RBAC matrix, design decisions (DC-1 to DC-31) |
| `docs/security_test_report.md` | Every security test, scan and finding, with the incident record of F-13 |
| `docs/evaluation.md` | EM-01 to EM-11 against their targets, the machine-learning comparison and the answers to RQ1 to RQ5 (EM-12 to EM-14: `security_test_report.md`) |
| `docs/cyber_tools_plan.md` | The mentor's recommendation and how each phase was built |
| `docs/uat_plan.md` | How RAN engineers rate the findings (EM-11) |
| `docs/worklog.md` | What was done each day, the problems met and the AI assistance used |

## Still to do before the final submission

* Review the drafts with the industry supervisor and record the feedback in the documents.
* Practise a backup restore once in a spare lab and record the result in the runbook.
* Add the results of the session with RAN engineers (EM-11).

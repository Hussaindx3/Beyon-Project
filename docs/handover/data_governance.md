# Data-governance recommendations

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`); objective O10 of the proposal |
| **Version** | 1.0 draft, 13 October 2026 |
| **For** | The RAN back-office and the owners of the site data |

These recommendations come from what the prototype found and measured on synthetic data: the
evaluation report (`docs/evaluation.md`), the security test report, and the dummy department sheet
of 993 sites checked as it is. They describe how the data should be looked after, whatever tool is
used. Each one names the evidence behind it and what would show that it works.

## 1. Name an owner for every group of fields

| Field group | Examples | Owner decides |
|---|---|---|
| Site identity | 3G, 4G and 5G site IDs, name | The ID format, how a site is renamed or merged |
| Location | Coordinates, address, province | Which source is right when two disagree |
| Ownership and sharing | Owned, Rented, OLO; shared; owner operator | What each value means (section 2) |
| Power and transmission | Power source, medium, capacity | The agreed value lists |
| Equipment | Units, serial numbers | Who may see a full serial number |
| Access and landlord | Access notes, landlord name and phone | Who may see them, how long they are kept (section 7) |

**Evidence:** every Review finding of the sheet check is a question only an owner can answer.
**Works when:** each Review finding has an owner and a date by which it is answered.

## 2. Define the fields that contradict each other

On the dummy sheet, 459 of 993 rows had two fields that disagree, although no single field was wrong:

| Rule | Rows | The question to settle |
|---|---|---|
| SH-12 | 253 | Ownership `OLO` (another operator's site) while "owned by Batelco" = Yes, or `Owned` with No |
| SH-13 | 161 | Not shared, yet another operator is named as owner |
| SH-14 | 42 | Power supplied by one operator on a site owned by the other |
| SH-15 | 3 | Two sites less than 10 m apart (co-located or a wrong position) |

Write one definition per field (what `OLO`, `Owned`, `Rented` and "owned by Batelco" mean, and which
combinations are allowed) into the data dictionary, then turn the allowed combinations into rules.
Until then they stay `Review`, not errors.
**Works when:** the Review count falls each month and no new combination appears.

## 3. One agreed format, checked before it is shared

Every department keeps its own copy of the site list in its own layout. Keep one agreed format (the
data dictionary) and make every exchange go through it:

* check a department sheet as it is before sharing it (Site Sheet Checker, `POST /sheets/check`);
* put the agreed value lists and ID formats into the sheet itself as drop-down lists and validation,
  so a wrong value cannot be typed (SH-03, SH-08 and SH-09 problems then disappear at the source);
* accept only `.xlsx` (never `.xlsm`) and CSV; never a workbook with macros.

**Evidence:** the six-file upload refused the department sheet (422) while the sheet checker read it;
the converter and the checker found the same 253 and 161 contradictions independently.
**Works when:** sheets arrive in the agreed format and pass the checker with no High problem.

## 4. Change trusted data only through a reviewed correction

* Every change to trusted data goes through a correction with a source and a justification, approved by
  a second RAN Engineer (four-eyes); nobody approves their own change.
* Nobody edits the database directly. If someone does, the hourly integrity check reports it
  (60 of 60 direct changes found in the evaluation); treat that as an incident (runbook, section 9).
* Records with a blocking problem are held back from publication with their reason, not published and
  fixed later.

**Works when:** integrity alerts stay at zero and every published change has a correction behind it.

## 5. Measure quality every month

| Measure | Evaluation (synthetic) | Suggested target |
|---|---|---|
| Completeness of mandatory fields (EM-01) | 99.92% → 100% | 100% in `core` |
| Probable duplicate sites (EM-02) | 20 → 0 | 0 in `core` |
| Blocking issues in published data | 301 → 0 | 0 |
| Issues resolved before publication (EM-03) | 65.3% | Rising every month |
| Review findings open | 459 on the dummy sheet | Falling every month |
| Anomaly findings triaged within 5 working days | — | 100% |

Publish the figures on the Data quality page and keep a monthly line in a log.

## 6. Treat each month's export as a change to be explained

Compare every new export with the trusted data before it is published (anomaly run, AN-01 to AN-08):
moved sites, revived sites, cloned serial numbers, replayed old files, vanished sites, capacity jumps,
overlapping sectors and mass changes. Each finding is triaged as confirmed or false positive with a
note; a false positive is a normal change explained, not ignored.
**Evidence:** in the evaluation, 82 of 82 suspicious changes were found and 0 of 121 normal changes flagged.

## 7. Protect personal and sensitive data (PDPL)

* Landlord names and phone numbers are personal data: keep only what the field team needs, encrypt them
  at rest (as the prototype does), show them in full only to Engineers, and set a retention period.
* Serial numbers and precise coordinates: full only to the roles that need them; everyone else sees
  masked values (`****1234`, about 1 km).
* Exports are always masked, logged, and reviewed when frequent (SB-10). A saved file is outside every
  control, so the number of people who may export is kept small.
* Never put real data in Git, e-mail, cloud storage, screenshots or test environments.

## 8. Review access regularly

* Every account belongs to one person; no shared accounts.
* Every month, review roles and disable accounts that are not needed (never delete: the audit log names them).
* Every quarter, the data owners confirm who holds each role.
* Admins manage accounts only; they do not approve data changes (separation of duties, design decision DC-21).

## 9. Make the log reach a person

The audit log is tamper-evident (4 of 4 tampering cases detected) and every sensitive action is in it
(19 of 19). But in F-13 the hourly check reported a damaged anchor for six days before anyone looked.
Send ERROR and WARNING events to the company's monitoring, and let an Auditor review open security
findings every week.

## 10. Manage rules like code

The rule catalogues (`backend/quality/rule_catalogue.yaml`, `backend/quality/sheet_rules.yaml`,
`backend/quality/anomaly_catalogue.yaml`, `backend/app/behaviour_rules.yaml`) are versioned and their SHA-256 is stored
with every run. Change a rule only through a reviewed change with the owner's agreement, and record why.
A new rule starts as `Review` until its meaning is confirmed.

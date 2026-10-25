# User acceptance session with RAN engineers (EM-11)

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.1 draft, 25 October 2026 (a task for RAN Guard and Check a link; the edited copy and its answer key made by `tools.make_uat_files`; what the student says; a rehearsal; the printable pack `uat_pack.html`) · 1.0, 13 October 2026 |
| **Measures** | EM-11 (usability: clarity and actionability of the findings) and part of RQ1 (are the security steps in the way of the work?) |
| **Target** | More than half of the participants rate the findings both clear and actionable (4 or 5 on Q1 and Q2) |

## 1. Who and how

* **Participants:** one or two RAN engineers of the RAN back-office, invited through the industry
  supervisor. Taking part is voluntary and anyone may stop at any time.
* **Privacy (PDPL):** participants are recorded as P1, P2 with their role only, never by name. Comments
  are written down in short form, without names or real site details. Nothing is recorded on audio or
  video, and no photograph shows a participant.
* **Data:** synthetic only: the department's dummy site sheet, an edited copy of it and the lab's
  synthetic dataset. No real Batelco data is shown, typed or uploaded.
* **Place and length:** on the student's laptop in the lab, about 40 minutes.
* **Accounts:** the student signs in; participants use the open session and never see or type a password.

## 2. Before the session

| When | What | Check |
|---|---|---|
| A week before | Ask the industry supervisor for one or two RAN engineers and a 40-minute slot | Date and place agreed |
| The day before | `docker compose ps` | Every service `Up` or `healthy` |
| The day before | `.venv\Scripts\python -m tools.restore_drill`: a backup before the session, which writes reviews and notes into the lab | `Restore drill: PASS` |
| The day before | `.venv\Scripts\python -m tools.make_uat_files "<the dummy sheet>"`: the edited copy for T2 and its answer key, in `data\uat\` (outside Git); copy the dummy sheet itself there too | Six cells changed, checked with the sheet check |
| The day before | `.venv\Scripts\python -m tools.make_link_samples`: the file for T6 (`data\samples\links\link_script.xlsx`); RAN Guard 1.3.1 installed | The link samples written |
| The day before | A first-month upload is published, and next month's upload has an anomaly run with findings (README, walkthrough) | The Anomalies page lists the run |
| The day before | Print `docs/uat_pack.html` (open it in Edge, Print): a task card and a feedback form for each participant, the observation sheet and `data\uat\answer_key.md` for the student only | Printed |
| Before they arrive | Sign in as an engineer (for example `eng1`); close every other window; switch notifications off | Only the dashboard and the `data\uat` folder are open |

## 3. What the student says

> Thank you for your time. I am testing my tool, not you: if something is unclear, that is what I need
> to know. Everything is invented test data. I will write down your role, not your name, and nothing
> is recorded. You can stop at any time. Please think aloud while you work; I will only tell you where
> to click. At the end there are six short statements to rate and three questions.

## 4. Tasks

The participant does the task; the student only explains where to click, notes the time and anything
unclear on the observation sheet, and does not help with the answer.

| # | Task | Where | Time | What to observe |
|---|---|---|---|---|
| T1 | Check the dummy sheet and open one Review finding in Excel by its row number | Dashboard, Check a sheet | 5 min | Can they find the row and say what is wrong? |
| T2 | Check the edited copy and say what to fix for each problem the copy added | Dashboard, Check a sheet | 10 min | For each row of the answer key: found, and a reasonable fix named? |
| T3 | Choose one validation issue of the latest run and say which correction they would propose | Data quality page: *Exports*, the issues of the latest run (masked CSV), opened in Excel | 5 min | Is the issue clear enough to correct it? |
| T4 | Open the site with the highest risk and decide: confirmed or false positive, with a note | Anomalies and site risk | 5 min | Do the findings explain why the site is suspicious? |
| T5 | Explain in their words why a second engineer must approve a correction | Discussion | 3 min | Is the four-eyes rule seen as reasonable or as a burden? |
| T6 | Scan `link_script.xlsx` with RAN Guard (right-click, *Scan with RAN Guard*) and say what they would do; then check the two links on the task card with *Check a link* and say whether they would open them | The laptop's desktop, Start menu | 5 min | Does the window tell them what to do? Do they trust a green link only because it is green? |

The answer key of T2 lists six changed cells: an empty province (SH-01), a site name used twice (SH-02),
a latitude with two digits swapped (SH-05, with SH-07), a formula in a text cell (SG-01), a link to a
network share (SG-04) and a link to an IP address without encryption (SG-05). The two links of T6 are
`http://192.0.2.10/admin` (yellow: not encrypted, an IP address) and `https://www.batelco.com` (green).

## 5. Questions

Each statement is rated from 1 (strongly disagree) to 5 (strongly agree).

| # | Statement |
|---|---|
| Q1 | The findings are clear: I understand what is wrong. |
| Q2 | The findings are actionable: I know what to do about them. |
| Q3 | I can find the record or the Excel row of a finding quickly. |
| Q4 | The Review category (two fields that disagree) is useful. |
| Q5 | The security steps (sign-in, roles, second approver) do not get in the way of the work. |
| Q6 | I would use this tool on our real data. |

Open questions:

* What was the most useful part?
* What was missing or confusing?
* Would RAN Guard's messages help you decide what to do with a file or a link?

## 6. Recording the results

Add one line per participant to `docs/uat_results.csv` (the header is already there):

```
participant,role,date,q1_clear,q2_actionable,q3_locate,q4_review,q5_no_disruption,q6_would_use,comment
P1,RAN Engineer,2026-11-05,4,5,4,4,3,4,"Row numbers make the sheet check fast to use"
```

Then run `python -m tools.evaluate`: section 9 of the report shows the averages, the comments and
whether EM-11 is met, and RQ1 quotes the rating of Q5. Copy the report to `docs/evaluation.md` and
add a line to the work log, with the observations of each task (times, what was not found or not
understood). Feedback from the session is recorded in the documents only. The paper forms carry no
name; keep them in a folder until the ratings are typed and checked, then shred them. Do not
photograph them.

## 7. Rehearsal

Before the session the student does T1 to T6 once alone, with a timer and the observation sheet, on
the same laptop and files: every task must work, and the times must fit in 40 minutes. Anything that
fails or takes too long is fixed first, and the rehearsal is recorded in the work log.

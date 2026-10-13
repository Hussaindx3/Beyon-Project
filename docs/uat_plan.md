# User acceptance session with RAN engineers (EM-11)

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Author** | Husain Abdulla (202204456), Bahrain Polytechnic · CLP at Beyon (Batelco), RAN Radio Back-office |
| **Version** | 1.0 draft, 13 October 2026 |
| **Measures** | EM-11 (usability: clarity and actionability of the findings) and part of RQ1 (are the security steps in the way of the work?) |
| **Target** | More than half of the participants rate the findings both clear and actionable (4 or 5 on Q1 and Q2) |

## 1. Who and how

* **Participants:** one or two RAN engineers of the RAN back-office, invited through the industry
  supervisor. Taking part is voluntary and anyone may stop at any time.
* **Privacy (PDPL):** participants are recorded as P1, P2 with their role only, never by name. Comments
  are written down in short form, without names or real site details.
* **Data:** synthetic only: the dummy site sheet and the lab's synthetic dataset. No real Batelco data
  is shown, typed or uploaded.
* **Place and length:** on the student's laptop in the lab, 30 to 40 minutes.
* **Accounts:** the student signs in; participants use the open session and never receive a password.

## 2. Before the session

1. `docker compose ps`: every service Up or healthy.
2. The dummy sheet and an edited copy (six cells changed) are in Documents.
3. A first-month upload is published and next month's upload has an anomaly run (README, walkthrough).
4. A printed copy of the questions in section 4 for each participant.

## 3. Tasks

The participant does the task; the student only explains where to click. Note how long each task
takes and anything that was unclear.

| # | Task | Where | What to observe |
|---|---|---|---|
| T1 | Check the dummy sheet and open one Review finding in Excel by its row number | Dashboard, Check a sheet | Can they find the row and say what is wrong? |
| T2 | Check the edited copy and say what to fix for each High problem | Dashboard, Check a sheet | Do the problem and the action explain the fix? |
| T3 | Choose one validation issue of an upload and say which correction they would propose | Data quality page, `GET /validation/issues` | Is the issue clear enough to correct it? |
| T4 | Open the site with the highest risk and decide: confirmed or false positive, with a note | Anomalies and site risk | Do the findings explain why the site is suspicious? |
| T5 | Explain in their words why a second engineer must approve a correction | Discussion | Is the four-eyes rule seen as reasonable or as a burden? |

## 4. Questions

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

## 5. Recording the results

Add one line per participant to `docs/uat_results.csv` (the header is already there):

```
participant,role,date,q1_clear,q2_actionable,q3_locate,q4_review,q5_no_disruption,q6_would_use,comment
P1,RAN Engineer,2026-11-05,4,5,4,4,3,4,"Row numbers make the sheet check fast to use"
```

Then run `python -m tools.evaluate`: section 9 of the report shows the averages, the comments and
whether EM-11 is met, and RQ1 quotes the rating of Q5. Copy the report to `docs/evaluation.md` and
add a line to the work log. Feedback from the session is recorded in the documents only.

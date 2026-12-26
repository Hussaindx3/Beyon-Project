# Working on this project with Claude Code

This is Husain Abdulla's (202204456) Bahrain Polytechnic CLP project at Beyon (Batelco), RAN back-office:
"A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection".
Read `docs/reference.md` for every feature and `docs/handover/runbook.md` for how the lab runs. Code, comments and
documents are in English; talk to the student in Gulf Arabic, simply, a few steps at a time.

## Rules that are never broken

* **Secrets.** Never open, print, copy or quote `.env`, `secrets/`, `*.token`, `*.dump`, passwords, tokens
  or keys, not even expired ones, not with any command. If a task seems to need one, stop and ask.
* **Data.** Synthetic data only. Do not open `data/` (captures, Suricata logs, samples, UAT files) or
  `backups/`. No real Batelco data ever. File names are never collected (PDPL).
* **Git.** The student reviews, commits, pushes and merges, always on a branch; you never do. Commits carry
  his name only, with no Co-Authored-By or session lines.
* **The lab.** Never `docker compose down -v`. Docker publishes Nginx on `127.0.0.1` only; never change a
  port to `0.0.0.0` or a network address. Never `tailscale funnel`. You never delete an account; the lab deletes
  one only through the dashboard, when an Admin asks and two RAN Engineers approve (DC-63; changed by the
  student, 23 Nov 2026).
* **Networks.** Defensive work on the lab only. Nothing is scanned, captured or tested on the company
  network without the written approval of Information Security. No attack tools; harmless samples only.
* **Honesty in documents.** Write in `docs/` only what was run and seen on the laptop; mark the rest as
  planned. The student writes the thesis himself; you may review, never write it. The bi-weekly reflections
  you may draft, from what was run and seen only; the student reads, corrects and submits them (changed by
  the student, 10 Nov 2026).
* **The student does the practical work.** He runs the commands, tests and tries every change himself.
  Explain each step; mark commands as "type this" and expected output as "expected (do not type)".

## How the code is built

* `backend/app` the API (FastAPI): every rule, role, seal and log. `backend/quality` the rules.
  `backend/guard` RAN Guard (Windows; its scan also runs in the API for "Check a file").
  `extension/` RAN Guard for the browser (Chrome, Edge). `frontend/dashboard` the dashboard (Streamlit).
  `tools/` scripts.
* The API decides everything; the dashboard only shows and asks, as the signed-in user
  (`dashboard/client.py`). A new page: its data in `logic.py` (no Streamlit there, so it is testable), its
  look in `views.py`, its menu entry in `app.py` and `logic.PAGES`, by permission (`backend/app/permissions.py`).
* Dashboard display rules (`views.py` docstring): no raw HTML (`unsafe_allow_html`, `st.html`), text from data
  through `logic.neutralise`, no `st.cache_*`, tables through `table()`, figures through `figures()`,
  colour never alone (the level is written too).
* Every change comes with tests in `tests/`. Before saying it is done:
  `.venv\Scripts\python -m pytest -q` (no failure) and `.venv\Scripts\python -m tools.security_scan --skip packages containers hardening`
  (Bandit and gitleaks PASS). Dashboard page tests need Streamlit in the venv:
  `.venv\Scripts\python -m pip install -r frontend/dashboard/requirements.txt`.
* See a dashboard change on the laptop: `docker compose up --build -d dashboard`, then
  https://127.0.0.1:8443/dashboard/.
* Documents to keep in step: `README.md`, `docs/user_manual.md`, `docs/design_spec.md` (design changes DC-,
  test cases TC-), `docs/security_test_report.md` (findings F-), `docs/threat_model.md`, `docs/worklog.md`
  (one row per day, with the AI assistance used).

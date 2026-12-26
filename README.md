# RAN Data Security Framework

**A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection**

Senior Project (CLP), Bahrain Polytechnic, at Batelco by Beyon (BSS Core back-office).

> **Data policy:** this project uses **synthetic data only**. Never add real Batelco
> records, IP addresses, credentials or site locations to this repository.

## The problem

Each department keeps its own copy of the Radio Access Network (RAN) site data, in its own format.
Records go missing, are duplicated or contradict each other, and nothing shows reliably who changed
a record, when or why.

## What the framework does

One trusted copy of the RAN data for every department, with quality and security enforced in the
same monthly workflow:

| Step | Control |
|------|---------|
| **Upload** | Raw data goes into an insert-only staging area and is never changed |
| **Validate** | 14 versioned rules (VR-01 to VR-14) check every upload; each issue has its severity |
| **Correct** | Four-eyes rule: a second engineer must approve, and the database refuses a self-approval |
| **Publish** | A gate lets only clean records into the trusted tables; the rest are held back with reasons |
| **Seal** | Every trusted record is sealed with HMAC-SHA256 and re-checked every hour |
| **Log** | Every security event is chained to the one before it; the chain head is anchored outside the database |

Around the workflow:

- **Access control:** 5 roles and 29 permissions, Argon2id passwords, lockout after 5 failures, tokens that expire after one hour.
- **Encryption and masking:** serial numbers encrypted with AES-256-GCM; precise values masked by role, and in every export.
- **Anomaly detection:** 8 detectors (AN-01 to AN-08) give each site a risk score; 11 behaviour rules (SB-01 to SB-11) watch the users.
- **RAN Guard:** checks files and links before they open: a Windows app, a Chrome and Edge extension, and *Check a file* on the dashboard (with ClamAV).
- **Network:** Nmap compares the open ports with the design; Suricata watches the traffic.
- **Dashboard:** Streamlit pages by role; it holds no secret and reads only through the API with the user's own token.

## Architecture

![The whole system on one page](docs/img/system_flow.png)

Seven hardened containers (PostgreSQL, migrate, API, jobs, dashboard, Nginx, ClamAV). Each is
read-only, with Linux capabilities dropped and memory and process limits. Only Nginx is published, on
`127.0.0.1` over HTTPS (TLS 1.2 and 1.3); the API and the database have no published port. Since
9 November 2026 the lab runs day and night on an Azure server, reached from the web only through
Cloudflare Access ([`DEPLOYMENT.md`](DEPLOYMENT.md)). The design follows a STRIDE threat model:
69 threats and 19 security requirements ([`docs/threat_model.md`](docs/threat_model.md)).

## Measured results

On synthetic data with a known answer key (seed 42, 1,000 sites, 16,488 records), from
[`docs/evaluation.md`](docs/evaluation.md):

| Measure | Result |
|---------|--------|
| Injected data errors found | **461 of 461**, no false alarms |
| Record changes made directly in the database, found by the seals | **60 of 60** |
| Kinds of audit-log tampering found | **4 of 4** |
| Suspicious changes found by the anomaly detectors | **82 of 82** |
| Unauthorised requests refused | **133 of 133**, 0 false denials |
| Completeness · duplicate sites · blocking issues | 99.92% → 100% · 20 → 0 · 301 → 0 |
| Time to validate 10,000 sites | **0.3 s** (slowest read p95: 10 ms) |

## Quick start (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pip install -e .
copy .env.example .env                                   # fill in every CHANGE_ME value
.venv\Scripts\python -m app.make_secrets                 # passwords and keys become Docker secrets
.venv\Scripts\python -m app.make_cert                    # the lab's HTTPS certificate
docker compose up --build
.venv\Scripts\python -m app.make_secrets --remove-from-env   # once it works: one copy of each secret
```

Then open <https://127.0.0.1:8443/dashboard/> (the certificate is self-signed: choose Advanced and
Proceed). Create the first account with
`docker compose exec api python -m app.users create --username admin1 --role Admin --generate`.

```powershell
.venv\Scripts\python -m pytest                 # the automated tests
.venv\Scripts\python -m tools.security_scan    # Bandit, pip-audit, container hardening, gitleaks
.venv\Scripts\python -m tools.evaluate         # every evaluation metric in one run
```

## Project structure

```
backend/      the API (FastAPI): security, rules, seals, audit chain, scheduled jobs
frontend/     the dashboard (Streamlit)
infra/        the HTTPS proxy (Nginx) and the Suricata rules
extension/    RAN Guard for the browser (Chrome and Edge)
tools/        security scan, evaluation, sheet import and check, diagrams
tests/        automated tests (pytest)
docs/         documents and diagrams
```

## Documentation

| Document | What it holds |
|----------|---------------|
| [`docs/reference.md`](docs/reference.md) | **Full reference:** every feature, command and endpoint |
| [`docs/user_manual.md`](docs/user_manual.md) | Using the system: every page by role, RAN Guard, Check a link |
| [`docs/design_spec.md`](docs/design_spec.md) | Database roles, API contract, RBAC matrix, design changes and test cases |
| [`docs/threat_model.md`](docs/threat_model.md) | Data-flow diagram, STRIDE analysis, risk register |
| [`docs/security_test_report.md`](docs/security_test_report.md) | Every security test, scan and finding |
| [`docs/evaluation.md`](docs/evaluation.md) | The measured results against each target |
| [`docs/data_dictionary.md`](docs/data_dictionary.md) | The six tables of the RAN data |
| [`docs/handover/`](docs/handover/README.md) | Runbook, backups and restore, governance advice, running on real data |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | The Azure server and Cloudflare Access |

# RAN Data Security Framework

A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection.
Senior Project (CLP), Bahrain Polytechnic, with Batelco (Beyon).

> **Data policy:** this project uses **synthetic data only**. Never add real Batelco
> records, IP addresses, credentials or site locations to this repository.

## Project structure

| Path | Purpose |
|------|---------|
| `app/` | FastAPI application (API, settings, database connection) |
| `data_generator/` | Synthetic RAN data generator |
| `tests/` | Automated tests (pytest) |
| `docs/` | Work log and project documents |
| `docker-compose.yml` | Starts PostgreSQL and the API together |
| `Dockerfile` | Builds the API image (Python 3.12, non-root user) |
| `.env.example` | Template for local settings; copy it to `.env` |

## Run the lab (Windows PowerShell)

```powershell
# 1. Create your local settings file (only once)
copy .env.example .env
# 2. Generate a strong password and paste it into .env as POSTGRES_PASSWORD
python -c "import secrets; print(secrets.token_urlsafe(24))"
# 3. Start everything
docker compose up --build
```

Then open:
- http://127.0.0.1:8000/health  → `{"status":"ok"}`
- http://127.0.0.1:8000/health/db  → `{"database":"ok"}`
- http://127.0.0.1:8000/docs  → interactive API documentation

Stop with `Ctrl + C`, or `docker compose down` from another terminal.

## Set up the database (tables, roles, data)

```powershell
# 1. Create the tables and the limited application account (run once, and after new migrations)
docker compose exec api alembic upgrade head
# 2. Load the synthetic CSV files from ./data into the staging area
docker compose exec api python -m app.loader --data /data
# 3. Check that the application account has only the permissions it needs
docker compose exec api python -m app.db_checks
```

The database has three areas: `staging` (raw uploads, insert-only), `core` (clean data with
strict constraints) and `app` (user accounts). The API connects as `ran_app`, which cannot
delete, drop or create tables, create roles or read password hashes. The administrator
account is used only for migrations.

## Generate synthetic data

The generator uses only the Python standard library, so it runs without installing anything:

```powershell
python -m data_generator.generate --sites 1000 --seed 42
```

It writes CSV files to `data/` (ignored by Git): `sites`, `sectors`, `cells`, `equipment`,
`controllers`, `transmission`, plus `ground_truth.csv`, the answer key listing every injected
error and the validation rule that should catch it. Error rates are set in
`data_generator/reference.py`. Use `--clean` for a dataset without errors, and `--sites 10000`
for performance tests.

## Measure baseline data quality

```powershell
python -m quality.profile --data data
```

Prints completeness and issue counts and saves them to `data/baseline.json` and
`data/baseline.md`. These "before" numbers are compared with the "after cleaning" numbers
at the end of the project.

## Run the tests

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

## Security measures already in place

- Passwords live only in `.env`, which Git ignores; `.env.example` holds placeholders.
- `.dockerignore` keeps `.env` and data out of the Docker image.
- The database has no published port: it is reachable only inside the Docker network.
- The API is bound to `127.0.0.1`, so other devices on the network cannot reach it.
- The API container runs as a non-root user.
- Error responses are generic; details go to the server log only.
- All database access goes through SQLAlchemy (parameterised queries).

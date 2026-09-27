"""Database permission checks for the application account (least privilege).

Connects as the limited application account and tries things it must be able
to do, and things it must NOT be able to do. Every forbidden action should be
refused by the database. The output is evidence for the security test report.

Usage inside the API container:
    python -m app.db_checks
"""
from sqlalchemy import text

from app.db import engine

# (description, SQL, should_succeed)
CHECKS = [
    ("Read staging data",                       "SELECT count(*) FROM staging.sites", True),
    ("Add a load batch record",                 "INSERT INTO staging.load_batch (source, loaded_by) VALUES ('check', 'check')", True),
    ("Change raw staging data",                 "UPDATE staging.sites SET site_name = 'x'", False),
    ("Delete raw staging data",                 "DELETE FROM staging.sites", False),
    ("Empty a table (TRUNCATE)",                "TRUNCATE core.sites", False),
    ("Delete clean data",                       "DELETE FROM core.sites", False),
    ("Drop a table",                            "DROP TABLE core.sites", False),
    ("Create a new table",                      "CREATE TABLE core.intruder (x int)", False),
    ("Create a table in public schema",         "CREATE TABLE public.intruder (x int)", False),
    ("Create a new database role",              "CREATE ROLE intruder", False),
    ("Read password hashes of database roles",  "SELECT rolpassword FROM pg_authid", False),
]


def run_checks() -> list:
    results = []
    with engine.connect() as conn:
        who = conn.execute(text("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user")).one()
        results.append(("Connected account is not a superuser", not who.rolsuper, f"connected as {who.current_user}"))
        conn.rollback()
        for description, statement, should_succeed in CHECKS:
            try:
                conn.execute(text(statement))
                succeeded, detail = True, "allowed"
            except Exception as error:   # the database refused the statement
                succeeded = False
                detail = str(getattr(error, "orig", error)).splitlines()[0]
            finally:
                conn.rollback()          # never keep any change made by a check
            passed = succeeded == should_succeed
            expected = "allowed" if should_succeed else "refused"
            results.append((f"{description} (expected: {expected})", passed, detail))
    return results


def main() -> None:
    results = run_checks()
    for description, passed, detail in results:
        print(f"[{'PASS' if passed else 'FAIL'}] {description} -> {detail}")
    failed = sum(1 for _, passed, _ in results if not passed)
    print(f"\n{len(results) - failed}/{len(results)} checks passed")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()

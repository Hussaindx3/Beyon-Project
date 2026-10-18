"""Database permission checks for the application account (least privilege).

Connects as the limited application account and tries things it must be able
to do, and things it must NOT be able to do. Every forbidden action should be
refused by the database. The output is evidence for the security test report.

Usage inside the API container:
    python -m app.db_checks
"""
import os

from sqlalchemy import func, or_, select, text

from app.config import settings
from app.db import engine
from app.schema import ENCRYPTED_FIELDS, ENCRYPTED_PREFIX, core_tables, correction_request, staging_tables

# (description, SQL or several SQL statements run in order, should_succeed)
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
    ("Change a stored validation result",       "UPDATE app.validation_run SET issue_count = 0", False),
    ("Delete validation issues",                "DELETE FROM app.validation_issue", False),
    ("Rewrite the text of an issue",            "UPDATE app.validation_issue SET message = 'x'", False),
    ("Change the status of an issue",           "UPDATE app.validation_issue SET status = status", True),
    ("Edit a correction after it was proposed", "UPDATE app.correction_request SET proposed_value = 'x'", False),
    ("Record a decision on a correction",       "UPDATE app.correction_request SET status = status", True),
    ("Delete a correction request",             "DELETE FROM app.correction_request", False),
    ("Store a self-approved correction (four-eyes rule)",
     "INSERT INTO app.correction_request (batch_id, table_name, record_id, action, source_reference, "
     "justification, proposed_by, status, decided_by) SELECT max(batch_id), 'sites', 'X', 'exclude', "
     "'check', 'check', 'same', 'approved', 'same' FROM staging.load_batch", False),
    ("Change a publication record",             "UPDATE app.publication SET records_published = 0", False),
    ("Delete the held-back list",               "DELETE FROM app.publication_holdback", False),
    ("Add an integrity seal",                   "INSERT INTO audit.integrity_seal (table_name, record_id, key_id, digest) "
                                                "VALUES ('check', 'check', 'check', 'check')", True),
    ("Change an integrity seal",                "UPDATE audit.integrity_seal SET digest = 'x'", False),
    ("Delete integrity alerts",                 "DELETE FROM audit.integrity_alert", False),
    ("Empty the integrity seals (TRUNCATE)",    "TRUNCATE audit.integrity_seal", False),
    ("Add an audit event",                      "INSERT INTO audit.audit_event (occurred_at, severity, event_type, "
                                                "message, key_id, prev_hash, event_hash) VALUES (now(), 'INFO', "
                                                "'check', 'check', 'check', 'x', 'x')", True),
    ("Rewrite an audit event",                  "UPDATE audit.audit_event SET message = 'x'", False),
    ("Delete audit events",                     "DELETE FROM audit.audit_event", False),
    ("Delete a chain anchor",                   "DELETE FROM audit.chain_anchor", False),
    ("Store a serial number in clear text in a raw upload",
     "INSERT INTO staging.equipment (batch_id, equipment_id, serial_number) "
     "SELECT max(batch_id), 'CHECK-1', 'SN0000000000' FROM staging.load_batch", False),
    ("Store a landlord's phone number in clear text in a raw upload",
     "INSERT INTO staging.sites (batch_id, site_id, landlord_phone) "
     "SELECT max(batch_id), 'CHECK-1', '+973 0000 0000' FROM staging.load_batch", False),
    ("Store site access information in clear text in the trusted data",
     "INSERT INTO core.sites (site_id, site_name, region, latitude, longitude, site_type, status, num_sectors, "
     "last_updated, access_info) VALUES ('BH-CAP-9998', 'Check', 'Capital', 26.2, 50.6, 'Macro', 'Active', 1, "
     "current_date, 'Key under the mat')", False),
    ("Store a serial number in clear text in the trusted data",
     "INSERT INTO core.equipment (equipment_id, site_id, equipment_type, vendor, model, serial_number, "
     "supported_technologies, status) SELECT 'CHECK-1', min(site_id), 'Antenna', 'x', 'x', 'SN0000000000', "
     "'4G', 'Active' FROM core.sites", False),
    ("Bring a logged-out token back (remove the revocation of a token that is still valid)",
     ("INSERT INTO app.revoked_tokens (jti, user_id, expires_at) "
      "SELECT 'db-check-valid', min(user_id), now() + interval '10 minutes' FROM app.users",
      "DELETE FROM app.revoked_tokens WHERE jti = 'db-check-valid'"), False),
    ("Change the expiry of a revoked token",   "UPDATE app.revoked_tokens SET expires_at = now()", False),
    ("Forget the revocation of an expired token (clean-up, F-08)",
     ("INSERT INTO app.revoked_tokens (jti, user_id, expires_at) "
      "SELECT 'db-check-expired', user_id, now() - interval '1 day' FROM app.users LIMIT 1",
      "DELETE FROM app.revoked_tokens WHERE jti = 'db-check-expired'"), True),
    ("Rewrite an anomaly finding (its score)",  "UPDATE app.anomaly SET score = 1", False),
    ("Delete anomaly findings",                 "DELETE FROM app.anomaly", False),
    ("Record a triage decision on a finding",   "UPDATE app.anomaly SET status = status", True),
    ("Rewrite a security finding (its score)", "UPDATE app.security_finding SET score = 1", False),
    ("Delete security findings",               "DELETE FROM app.security_finding", False),
    ("Record a triage decision on a security finding", "UPDATE app.security_finding SET status = status", True),
    ("Store a site that breaks a core rule",
     "INSERT INTO core.sites (site_id, site_name, region, latitude, longitude, site_type, status, num_sectors, "
     "last_updated) VALUES ('bad_id_1', 'x', 'Capital', 26.2, 50.6, 'Macro', 'Active', 1, current_date)", False),
]


def admin_password_absent() -> tuple:
    """Threat model F-01: the API container must not hold the administrator password."""
    absent = settings.postgres_password is None and "POSTGRES_PASSWORD" not in os.environ
    detail = "not present in this container" if absent else "PRESENT in this container"
    return ("Administrator password is not available to the API", absent, detail)


def secrets_not_in_environment() -> tuple:
    """Threat model F-06: passwords and keys come from /run/secrets, not from environment variables."""
    exposed = sorted(name for name in ("POSTGRES_PASSWORD", "APP_DB_PASSWORD", "JWT_SECRET", "RECORD_HMAC_KEY",
                                       "AUDIT_CHAIN_KEY", "DATA_ENCRYPTION_KEY") if name in os.environ)
    detail = "read from /run/secrets" if not exposed else "visible in the environment: " + ", ".join(exposed)
    return ("No password or key is an environment variable", not exposed, detail)


def encrypted_places() -> list:
    """For every encrypted field, a query that counts its values and those in clear text, in the raw
    uploads, the trusted data and the correction requests."""
    places = []
    clear = f"{ENCRYPTED_PREFIX}%"
    for table, fields in ENCRYPTED_FIELDS.items():
        for field in fields:
            for stored in (staging_tables[table], core_tables[table]):
                column = stored.c[field]
                places.append(select(func.count(column), func.count().filter(column.not_like(clear))))
            places.append(select(func.count(), func.count().filter(or_(correction_request.c.old_value.not_like(clear),
                                                                       correction_request.c.proposed_value.not_like(clear))))
                          .where(correction_request.c.table_name == table, correction_request.c.field == field))
    return places


def sensitive_values_encrypted_at_rest(conn) -> tuple:
    """SR-09: no serial number, access note or landlord detail is stored in clear text anywhere
    (only counts are shown, never values)."""
    stored, clear = 0, 0
    for query in encrypted_places():
        found = conn.execute(query).one()
        stored, clear = stored + found[0], clear + found[1]
    conn.rollback()
    detail = f"{stored} stored, {clear} in clear text"
    return ("No sensitive value (serial number, site access, landlord) is stored in clear text", clear == 0, detail)


def run_checks() -> list:
    results = [admin_password_absent(), secrets_not_in_environment()]
    with engine.connect() as conn:
        who = conn.execute(text("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user")).one()
        results.append(("Connected account is not a superuser", not who.rolsuper, f"connected as {who.current_user}"))
        conn.rollback()
        results.append(sensitive_values_encrypted_at_rest(conn))
        for description, statement, should_succeed in CHECKS:
            try:
                for part in ([statement] if isinstance(statement, str) else statement):
                    conn.execute(text(part))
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

"""Database schema (tables and constraints).

The database has three areas ("schemas"):

* staging - raw data exactly as uploaded. Every column is text and may be empty,
            so dirty data can be loaded and then inspected by the quality engine
            (sensitive fields are stored encrypted, see ENCRYPTED_FIELDS).
* core    - clean, validated data. Types, primary keys, foreign keys and CHECK
            constraints make the database itself reject invalid records.
* app     - application data such as user accounts.

Keeping raw and clean data apart means bad data never reaches the trusted tables.
"""
from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, Column, Date, DateTime,
                        ForeignKey, Identity, Index, Integer, MetaData, Numeric, SmallInteger,
                        String, Table, Text, func)

STAGING, CORE, APP, AUDIT = "staging", "core", "app", "audit"
metadata = MetaData()

# 64-bit IDs in PostgreSQL; plain INTEGER in the SQLite test database so IDs still auto-increment
BigId = BigInteger().with_variant(Integer, "sqlite")

# Columns of each RAN file (must match the CSV headers exactly)
RAN_COLUMNS = {
    "controllers": ["controller_id", "controller_type", "region", "status"],
    "sites": ["site_id", "site_name", "region", "latitude", "longitude", "site_type",
              "status", "num_sectors", "on_air_date", "last_updated",
              # added 5 Oct after the mentor's review: how to reach the site, and who owns it
              "access_info", "landlord_name", "landlord_phone"],
    "sectors": ["sector_id", "site_id", "sector_number", "azimuth"],
    "cells": ["cell_id", "sector_id", "technology", "band", "controller_id", "status"],
    "equipment": ["equipment_id", "site_id", "equipment_type", "vendor", "model",
                  "serial_number", "supported_technologies", "status"],
    "transmission": ["link_id", "site_id", "far_end_id", "medium", "capacity_mbps", "status"],
}

# Fields stored ENCRYPTED wherever they appear: the raw upload, correction requests and core
# (AES-256-GCM in the API, see app/field_crypto.py). CHECK constraints below make the database
# itself refuse a clear-text value in these columns.
ENCRYPTED_FIELDS = {"equipment": ("serial_number",),
                    # physical-security details and personal data (Bahrain PDPL, Law No. 30 of 2018)
                    "sites": ("access_info", "landlord_name", "landlord_phone")}
ENCRYPTED_PREFIX = "enc:v1:"


def encrypted_only(column: str, nullable: bool = True) -> str:
    """SQL condition: the column holds nothing, or a value in the encrypted format."""
    condition = f"{column} LIKE '{ENCRYPTED_PREFIX}%'"
    return f"{column} IS NULL OR {condition}" if nullable else condition


def correction_rule() -> str:
    """SQL condition: a correction of an encrypted field keeps its old and proposed value encrypted."""
    fields = " OR ".join(f"(table_name = '{table}' AND field IN ({', '.join(repr(f) for f in fields)}))"
                         for table, fields in ENCRYPTED_FIELDS.items())
    return f"NOT ({fields}) OR (({encrypted_only('old_value')}) AND ({encrypted_only('proposed_value')}))"


# --------------------------------------------------------------------------- staging

load_batch = Table(
    "load_batch", metadata,
    Column("batch_id", BigId, Identity(), primary_key=True),
    Column("source", Text, nullable=False),
    Column("loaded_by", Text, nullable=False),
    Column("loaded_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("row_count", Integer, server_default="0", nullable=False),
    schema=STAGING,
)

staging_tables = {
    name: Table(
        name, metadata,
        Column("row_id", BigId, Identity(), primary_key=True),
        Column("batch_id", BigInteger, ForeignKey(f"{STAGING}.load_batch.batch_id"), nullable=False),
        *[Column(col, Text) for col in columns],
        *[CheckConstraint(encrypted_only(field), name=f"ck_staging_{name}_{field}_encrypted")
          for field in ENCRYPTED_FIELDS.get(name, ())],
        schema=STAGING,
    )
    for name, columns in RAN_COLUMNS.items()
}

# --------------------------------------------------------------------------- core (clean data)

REGIONS = "('Capital', 'Muharraq', 'Northern', 'Southern')"


def published_in() -> Column:
    """Which publication last wrote the record (traceability back to the run, batch and rules)."""
    return Column("last_publication_id", BigInteger)

controllers = Table(
    "controllers", metadata,
    Column("controller_id", String(20), primary_key=True),
    Column("controller_type", String(3), nullable=False),
    Column("region", String(20), nullable=False),
    Column("status", String(20), nullable=False),
    CheckConstraint("controller_type IN ('BSC', 'RNC')", name="ck_controller_type"),
    CheckConstraint(f"region IN {REGIONS}", name="ck_controller_region"),
    published_in(),
    schema=CORE,
)

sites = Table(
    "sites", metadata,
    Column("site_id", String(20), primary_key=True),
    Column("site_name", String(100), nullable=False),
    Column("region", String(20), nullable=False),
    Column("latitude", Numeric(9, 6), nullable=False),
    Column("longitude", Numeric(9, 6), nullable=False),
    Column("site_type", String(20), nullable=False),
    Column("status", String(20), nullable=False),
    Column("num_sectors", SmallInteger, nullable=False),
    Column("on_air_date", Date),
    Column("last_updated", Date, nullable=False),
    # Encrypted (see ENCRYPTED_FIELDS); empty until a publication that carries them
    Column("access_info", Text),
    Column("landlord_name", Text),
    Column("landlord_phone", Text),
    *[CheckConstraint(encrypted_only(field), name=f"ck_site_{field}_encrypted")
      for field in ("access_info", "landlord_name", "landlord_phone")],
    # Regular expressions are PostgreSQL syntax; the in-memory test database skips this one check
    CheckConstraint("site_id ~ '^BH-(CAP|MUH|NOR|SOU)-[0-9]{4}$'", name="ck_site_id_format")
    .ddl_if(dialect="postgresql"),
    CheckConstraint(f"region IN {REGIONS}", name="ck_site_region"),
    CheckConstraint("latitude BETWEEN 25.55 AND 26.35 AND longitude BETWEEN 50.35 AND 50.85",
                    name="ck_site_in_bahrain"),
    CheckConstraint("site_type IN ('Macro', 'Micro', 'Indoor', 'Small Cell')", name="ck_site_type"),
    CheckConstraint("status IN ('Planned', 'Active', 'Decommissioned')", name="ck_site_status"),
    CheckConstraint("num_sectors BETWEEN 1 AND 4", name="ck_site_num_sectors"),
    published_in(),
    schema=CORE,
)

sectors = Table(
    "sectors", metadata,
    Column("sector_id", String(30), primary_key=True),
    Column("site_id", String(20), ForeignKey(f"{CORE}.sites.site_id"), nullable=False),
    Column("sector_number", SmallInteger, nullable=False),
    Column("azimuth", SmallInteger, nullable=False),
    CheckConstraint("sector_number BETWEEN 1 AND 4", name="ck_sector_number"),
    CheckConstraint("azimuth BETWEEN 0 AND 359", name="ck_sector_azimuth"),
    published_in(),
    schema=CORE,
)

cells = Table(
    "cells", metadata,
    Column("cell_id", String(40), primary_key=True),
    Column("sector_id", String(30), ForeignKey(f"{CORE}.sectors.sector_id"), nullable=False),
    Column("technology", String(2), nullable=False),
    Column("band", String(10), nullable=False),
    Column("controller_id", String(20), ForeignKey(f"{CORE}.controllers.controller_id")),
    Column("status", String(20), nullable=False),
    CheckConstraint("technology IN ('2G', '3G', '4G', '5G')", name="ck_cell_technology"),
    # Defence in depth: the database itself enforces the technology/controller rule
    CheckConstraint("(technology IN ('2G', '3G') AND controller_id IS NOT NULL) OR "
                    "(technology IN ('4G', '5G') AND controller_id IS NULL)",
                    name="ck_cell_controller_rule"),
    CheckConstraint("status IN ('Active', 'Locked', 'Decommissioned')", name="ck_cell_status"),
    published_in(),
    schema=CORE,
)

equipment = Table(
    "equipment", metadata,
    Column("equipment_id", String(20), primary_key=True),
    Column("site_id", String(20), ForeignKey(f"{CORE}.sites.site_id"), nullable=False),
    Column("equipment_type", String(20), nullable=False),
    Column("vendor", String(30), nullable=False),
    Column("model", String(30), nullable=False),
    Column("serial_number", Text, nullable=False),        # sensitive: stored encrypted (AES-256-GCM)
    Column("supported_technologies", String(20), nullable=False),
    Column("status", String(20), nullable=False),
    CheckConstraint("equipment_type IN ('Baseband', 'Radio Unit', 'Antenna')", name="ck_equipment_type"),
    CheckConstraint("status IN ('Active', 'Spare', 'Decommissioned')", name="ck_equipment_status"),
    CheckConstraint(encrypted_only("serial_number", nullable=False), name="ck_equipment_serial_encrypted"),
    published_in(),
    schema=CORE,
)

transmission = Table(
    "transmission", metadata,
    Column("link_id", String(20), primary_key=True),
    Column("site_id", String(20), ForeignKey(f"{CORE}.sites.site_id"), nullable=False),
    Column("far_end_id", String(20), nullable=False),
    Column("medium", String(20), nullable=False),
    Column("capacity_mbps", Integer, nullable=False),
    Column("status", String(20), nullable=False),
    CheckConstraint("medium IN ('Fibre', 'Microwave')", name="ck_tx_medium"),
    CheckConstraint("capacity_mbps BETWEEN 100 AND 10000", name="ck_tx_capacity"),
    CheckConstraint("status IN ('Active', 'Decommissioned')", name="ck_tx_status"),
    published_in(),
    schema=CORE,
)

# The six trusted tables by name, parents first (the order records are published in)
core_tables = {"controllers": controllers, "sites": sites, "sectors": sectors, "cells": cells,
               "equipment": equipment, "transmission": transmission}

# --------------------------------------------------------------------------- app (users)

ROLES = ("Admin", "RAN Engineer", "Data Analyst", "Auditor", "Intern")

users = Table(
    "users", metadata,
    Column("user_id", Integer, Identity(), primary_key=True),
    # unique among the accounts that are not deleted (index below): a deleted account's name may be given to a new
    # account, which has its own ID (DC-66)
    Column("username", String(50), nullable=False),
    Column("password_hash", Text, nullable=False),      # Argon2id hash, never the password
    Column("role", String(20), nullable=False),
    Column("is_active", Boolean, server_default="true", nullable=False),
    Column("failed_attempts", SmallInteger, server_default="0", nullable=False),
    Column("locked_until", DateTime(timezone=True)),
    # Tokens issued before this moment are refused (set when the password changes)
    Column("tokens_valid_after", DateTime(timezone=True)),
    # Temporary password (set by an admin or generated): must be changed at first sign-in, before it expires
    Column("must_change_password", Boolean, server_default="false", nullable=False),
    Column("temp_password_expires_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    # Deleted when two RAN Engineers approved it (DC-63): the row stays, so the history keeps its name and the name
    # stays with its ID (its name may be given to a new account, DC-66); it can never sign in or be enabled again
    Column("deleted_at", DateTime(timezone=True)),
    CheckConstraint("role IN ('Admin', 'RAN Engineer', 'Data Analyst', 'Auditor', 'Intern')",
                    name="ck_user_role"),
    schema=APP,
)
Index("uq_users_live_username", users.c.username, unique=True,
      postgresql_where=users.c.deleted_at.is_(None), sqlite_where=users.c.deleted_at.is_(None))

# Deleting an account (DC-63): an Admin asks, two RAN Engineers approve. Both tables are insert-only for the API.
account_deletion = Table(
    "account_deletion", metadata,
    Column("request_id", Integer, Identity(), primary_key=True),
    Column("user_id", Integer, ForeignKey(f"{APP}.users.user_id"), nullable=False),
    Column("username", String(50), nullable=False),            # the account, as it was named
    Column("requested_by", String(50), nullable=False),
    Column("requested_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    CheckConstraint("requested_by <> username", name="ck_deletion_not_own"),
    schema=APP,
)

account_deletion_decision = Table(
    "account_deletion_decision", metadata,
    Column("request_id", Integer, ForeignKey(f"{APP}.account_deletion.request_id"), primary_key=True),
    Column("decided_by", String(50), primary_key=True),       # one decision per person and request
    Column("decision", String(10), nullable=False),
    Column("decided_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    # copied from the request so the database itself refuses a decision by the Admin who asked or by the account
    Column("requested_by", String(50), nullable=False),
    Column("username", String(50), nullable=False),
    CheckConstraint("decision IN ('approved', 'refused')", name="ck_deletion_decision"),
    CheckConstraint("decided_by <> requested_by AND decided_by <> username", name="ck_deletion_second_people"),
    schema=APP,
)

# "Forgot your password?" (DC-68): a person asks on the sign-in page; an Admin gives a temporary password in person
# and the request closes. Both tables are insert-only for the API: a request is never changed, its end is a new row.
password_reset_request = Table(
    "password_reset_request", metadata,
    Column("request_id", Integer, Identity(), primary_key=True),
    Column("user_id", Integer, ForeignKey(f"{APP}.users.user_id"), nullable=False),
    Column("username", String(50), nullable=False),            # the account, as it was named
    Column("requested_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    schema=APP,
)

password_reset_outcome = Table(
    "password_reset_outcome", metadata,
    Column("request_id", Integer, ForeignKey(f"{APP}.password_reset_request.request_id"), primary_key=True),
    Column("outcome", String(10), nullable=False),             # reset: a temporary password was given; dismissed
    Column("decided_by", String(50), nullable=False),          # the Admin, or "cli" for the lab server's command
    Column("decided_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    CheckConstraint("outcome IN ('reset', 'dismissed')", name="ck_reset_outcome"),
    schema=APP,
)

revoked_tokens = Table(
    "revoked_tokens", metadata,
    Column("jti", String(36), primary_key=True),          # unique ID of a logged-out token
    Column("user_id", Integer, ForeignKey(f"{APP}.users.user_id"), nullable=False),
    Column("revoked_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    schema=APP,
)

# --------------------------------------------------------------------------- app (data quality)

validation_run = Table(
    "validation_run", metadata,
    Column("run_id", BigId, Identity(), primary_key=True),
    Column("batch_id", BigInteger, ForeignKey(f"{STAGING}.load_batch.batch_id"), nullable=False),
    Column("started_by", String(50), nullable=False),
    Column("started_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("as_of", Date, nullable=False),                       # reference date for currentness rules
    Column("catalogue_version", String(20), nullable=False),
    Column("catalogue_sha256", String(64), nullable=False),      # exactly which rules produced the result
    Column("issue_count", Integer, nullable=False),
    Column("kind", String(10), nullable=False, server_default="raw"),     # raw | corrected
    Column("corrections_applied", Integer, nullable=False, server_default="0"),
    CheckConstraint("kind IN ('raw', 'corrected')", name="ck_run_kind"),
    schema=APP,
)

validation_issue = Table(
    "validation_issue", metadata,
    Column("issue_id", BigId, Identity(), primary_key=True),
    Column("run_id", BigInteger, ForeignKey(f"{APP}.validation_run.run_id"), nullable=False),
    Column("rule_id", String(10), nullable=False),
    Column("rule_name", String(80), nullable=False),
    Column("dimension", String(30), nullable=False),
    Column("severity", String(10), nullable=False),
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("field", Text, nullable=False),
    Column("message", Text, nullable=False),
    Column("action", Text, nullable=False),
    Column("related_id", Text, nullable=False, server_default=""),
    Column("status", String(20), nullable=False, server_default="Open"),
    CheckConstraint("severity IN ('High', 'Medium', 'Low')", name="ck_issue_severity"),
    CheckConstraint("status IN ('Open', 'Resolved', 'Accepted')", name="ck_issue_status"),
    Index("ix_issue_run_rule", "run_id", "rule_id"),
    schema=APP,
)

# Correction requests (FR-05): a change to RAN data is only a PROPOSAL until a second
# engineer approves it. Raw data in staging is never changed; approved corrections are
# applied on top of it when the data is checked again or published.
correction_request = Table(
    "correction_request", metadata,
    Column("request_id", BigId, Identity(), primary_key=True),
    Column("batch_id", BigInteger, ForeignKey(f"{STAGING}.load_batch.batch_id"), nullable=False),
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("action", String(10), nullable=False),          # update | exclude | rename
    Column("field", Text, nullable=False, server_default=""),
    Column("old_value", Text),
    Column("proposed_value", Text),
    Column("source_reference", Text, nullable=False),     # where the correct value comes from
    Column("justification", Text, nullable=False),
    Column("issue_id", BigInteger, ForeignKey(f"{APP}.validation_issue.issue_id")),
    Column("proposed_by", String(50), nullable=False),
    Column("proposed_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("status", String(10), nullable=False, server_default="pending"),
    Column("decided_by", String(50)),
    Column("decided_at", DateTime(timezone=True)),
    Column("decision_note", Text),
    CheckConstraint("action IN ('update', 'exclude', 'rename')", name="ck_correction_action"),
    CheckConstraint("status IN ('pending', 'approved', 'rejected')", name="ck_correction_status"),
    # Four-eyes rule (SoD-1) enforced by the database itself, not only by the API
    CheckConstraint("decided_by IS NULL OR decided_by <> proposed_by", name="ck_correction_four_eyes"),
    # A proposed or old value of an encrypted field is stored encrypted too
    CheckConstraint(correction_rule(), name="ck_correction_sensitive_encrypted"),
    Index("ix_correction_batch_status", "batch_id", "status"),
    schema=APP,
)


# Publication (moving checked, corrected data into core). One row per publication, never
# changed afterwards; the records that were held back are listed with their reasons.
publication = Table(
    "publication", metadata,
    Column("publication_id", BigId, Identity(), primary_key=True),
    Column("run_id", BigInteger, ForeignKey(f"{APP}.validation_run.run_id"), nullable=False,
           unique=True),                                   # a reviewed run is published at most once
    Column("batch_id", BigInteger, nullable=False),
    Column("published_by", String(50), nullable=False),
    Column("published_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("catalogue_version", String(20), nullable=False),
    Column("catalogue_sha256", String(64), nullable=False),
    Column("corrections_applied", Integer, nullable=False),
    Column("records_published", Integer, nullable=False),
    Column("records_held_back", Integer, nullable=False),
    Column("by_table", JSON, nullable=False),               # {table: {published, held_back}}
    Column("held_back_reasons", JSON, nullable=False),      # {reason: count}
    Column("metrics", JSON, nullable=False),                # before/after figures (EM-01 to EM-03)
    schema=APP,
)

# A site sheet (DC-61) refused by another engineer. Approval is its publication; a sheet with neither waits.
# Insert-only for the API: a decision is never changed (migration 0015).
site_sheet_decision = Table(
    "site_sheet_decision", metadata,
    Column("batch_id", BigInteger, ForeignKey(f"{STAGING}.load_batch.batch_id"), primary_key=True),
    Column("decision", String(10), nullable=False),
    Column("decided_by", Text, nullable=False),
    Column("decided_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("note", Text, nullable=True),
    CheckConstraint("decision IN ('rejected')", name="ck_site_sheet_decision"),
    schema=APP,
)

publication_holdback = Table(
    "publication_holdback", metadata,
    Column("holdback_id", BigId, Identity(), primary_key=True),
    Column("publication_id", BigInteger, ForeignKey(f"{APP}.publication.publication_id"), nullable=False),
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("reasons", Text, nullable=False),               # rule IDs and codes only, never data values
    Index("ix_holdback_publication_table", "publication_id", "table_name"),
    schema=APP,
)


# Anomaly detection (W6): an upload compared with the trusted data. Runs and findings are
# insert-only for the API; a finding may change only its triage columns (confirmed or false
# positive, by whom, when and why), so the original finding is never rewritten.
anomaly_run = Table(
    "anomaly_run", metadata,
    Column("run_id", BigId, Identity(), primary_key=True),
    Column("batch_id", BigInteger, ForeignKey(f"{STAGING}.load_batch.batch_id"), nullable=False),
    Column("started_by", String(50), nullable=False),
    Column("started_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("catalogue_version", String(20), nullable=False),
    Column("catalogue_sha256", String(64), nullable=False),
    Column("corrections_applied", Integer, nullable=False),
    Column("records_compared", Integer, nullable=False),
    Column("anomaly_count", Integer, nullable=False),
    Column("by_detector", JSON, nullable=False),            # {detector_id: count}
    Column("sites_high", Integer, nullable=False),
    Column("sites_medium", Integer, nullable=False),
    Column("sites_low", Integer, nullable=False),
    Column("batch_flags", Integer, nullable=False),         # findings about the upload as a whole
    schema=APP,
)

anomaly = Table(
    "anomaly", metadata,
    Column("anomaly_id", BigId, Identity(), primary_key=True),
    Column("run_id", BigInteger, ForeignKey(f"{APP}.anomaly_run.run_id"), nullable=False),
    Column("detector_id", String(10), nullable=False),
    Column("detector_name", String(60), nullable=False),
    Column("score", SmallInteger, nullable=False),
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("site_id", Text),
    Column("related_id", Text, nullable=False, server_default=""),
    Column("message", Text, nullable=False),               # never coordinates or serial numbers
    Column("status", String(20), nullable=False, server_default="open"),
    Column("triaged_by", String(50)),
    Column("triaged_at", DateTime(timezone=True)),
    Column("triage_note", Text),
    CheckConstraint("status IN ('open', 'confirmed', 'false_positive')", name="ck_anomaly_status"),
    CheckConstraint("score BETWEEN 1 AND 100", name="ck_anomaly_score"),
    Index("ix_anomaly_run_detector", "run_id", "detector_id"),
    schema=APP,
)


# Security behaviour findings (W6): patterns found in the audit log. Insert-only for the API
# (a finding is never rewritten; the same finding is never stored twice, thanks to its
# fingerprint); only the triage columns can change, and only an Auditor may triage.
security_finding = Table(
    "security_finding", metadata,
    Column("finding_id", BigId, Identity(), primary_key=True),
    Column("fingerprint", String(32), nullable=False, unique=True),
    Column("detector_id", String(10), nullable=False),
    Column("detector_name", String(60), nullable=False),
    Column("score", SmallInteger, nullable=False),
    Column("subject", String(50), nullable=False),            # the user concerned, or "system"
    Column("first_event_id", BigInteger, nullable=False),     # the audit events behind the finding
    Column("last_event_id", BigInteger, nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("message", Text, nullable=False),
    Column("found_by", String(50), nullable=False),
    Column("found_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("status", String(20), nullable=False, server_default="open"),
    Column("triaged_by", String(50)),
    Column("triaged_at", DateTime(timezone=True)),
    Column("triage_note", Text),
    CheckConstraint("status IN ('open', 'confirmed', 'false_positive')", name="ck_finding_status"),
    CheckConstraint("score BETWEEN 1 AND 100", name="ck_finding_score"),
    CheckConstraint("triaged_by IS NULL OR triaged_by <> subject", name="ck_finding_not_own"),
    Index("ix_finding_subject", "subject", "occurred_at"),
    schema=APP,
)


# --------------------------------------------------------------------------- audit (evidence)
# Append-only for the API: INSERT and SELECT only, and a trigger refuses UPDATE, DELETE and
# TRUNCATE even for an account that was given more rights by mistake (SoD-3, SR-07).

# Integrity seal (SR-06): HMAC-SHA256 of a record's content, made with a key the database never
# sees. A record changed outside the publication process no longer matches its latest seal.
integrity_seal = Table(
    "integrity_seal", metadata,
    Column("seal_id", BigId, Identity(), primary_key=True),
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("publication_id", BigInteger),                  # the publication that wrote this version
    Column("algorithm", String(20), nullable=False, server_default="HMAC-SHA256"),
    Column("key_id", String(20), nullable=False),
    Column("digest", String(64), nullable=False),
    Column("sealed_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Index("ix_seal_record", "table_name", "record_id", "seal_id"),
    schema=AUDIT,
)

# One verification sweep over every trusted record, and what it found
integrity_check = Table(
    "integrity_check", metadata,
    Column("check_id", BigId, Identity(), primary_key=True),
    Column("started_by", String(50), nullable=False),
    Column("checked_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("key_id", String(20), nullable=False),
    Column("records_checked", Integer, nullable=False),
    Column("verified", Integer, nullable=False),
    Column("mismatched", Integer, nullable=False),          # changed after sealing
    Column("unsealed", Integer, nullable=False),            # in core without any seal
    Column("missing", Integer, nullable=False),             # sealed, but no longer in core
    Column("unknown_key", Integer, nullable=False),         # sealed with a key this API does not hold
    schema=AUDIT,
)

integrity_alert = Table(
    "integrity_alert", metadata,
    Column("alert_id", BigId, Identity(), primary_key=True),
    Column("check_id", BigInteger, ForeignKey(f"{AUDIT}.integrity_check.check_id")),   # empty: found on read
    Column("table_name", String(20), nullable=False),
    Column("record_id", Text, nullable=False),
    Column("kind", String(20), nullable=False),
    Column("detected_by", String(50), nullable=False),
    Column("detected_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    CheckConstraint("kind IN ('mismatch', 'unsealed', 'missing', 'unknown_key')", name="ck_alert_kind"),
    Index("ix_alert_check", "check_id", "kind"),
    schema=AUDIT,
)

# Tamper-evident audit log (SR-07): every security event, each chained to the one before it.
# event_hash = HMAC-SHA256(key, prev_hash + the event's fields). Deleting, editing or reordering
# an event breaks the chain at that point; the key is held only by the API.
audit_event = Table(
    "audit_event", metadata,
    Column("event_id", BigId, Identity(), primary_key=True),
    Column("occurred_at", DateTime(timezone=True), nullable=False),   # server time, UTC
    Column("severity", String(10), nullable=False),                   # INFO | WARNING | ERROR
    Column("event_type", String(40), nullable=False),                 # e.g. login_failed, access_denied
    Column("username", String(50), nullable=False, server_default=""),
    Column("message", Text, nullable=False),                          # never passwords, tokens or data values
    Column("key_id", String(20), nullable=False),
    Column("prev_hash", String(64), nullable=False),
    Column("event_hash", String(64), nullable=False),
    Index("ix_audit_event_type", "event_type", "event_id"),
    schema=AUDIT,
)

# A copy of the chain head taken at a moment in time. Also written to a file on a separate
# volume, so cutting events off the end of the chain is noticed even if the database is rewritten.
chain_anchor = Table(
    "chain_anchor", metadata,
    Column("anchor_id", BigId, Identity(), primary_key=True),
    Column("last_event_id", BigInteger, nullable=False),
    Column("last_hash", String(64), nullable=False),
    Column("event_count", Integer, nullable=False),
    Column("anchored_by", String(50), nullable=False),
    Column("anchored_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    schema=AUDIT,
)

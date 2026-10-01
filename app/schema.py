"""Database schema (tables and constraints).

The database has three areas ("schemas"):

* staging - raw data exactly as uploaded. Every column is text and may be empty,
            so dirty data can be loaded and then inspected by the quality engine.
* core    - clean, validated data. Types, primary keys, foreign keys and CHECK
            constraints make the database itself reject invalid records.
* app     - application data such as user accounts.

Keeping raw and clean data apart means bad data never reaches the trusted tables.
"""
from sqlalchemy import (JSON, BigInteger, Boolean, CheckConstraint, Column, Date, DateTime,
                        ForeignKey, Identity, Index, Integer, MetaData, Numeric, SmallInteger,
                        String, Table, Text, func)

STAGING, CORE, APP = "staging", "core", "app"
metadata = MetaData()

# 64-bit IDs in PostgreSQL; plain INTEGER in the SQLite test database so IDs still auto-increment
BigId = BigInteger().with_variant(Integer, "sqlite")

# Columns of each RAN file (must match the CSV headers exactly)
RAN_COLUMNS = {
    "controllers": ["controller_id", "controller_type", "region", "status"],
    "sites": ["site_id", "site_name", "region", "latitude", "longitude", "site_type",
              "status", "num_sectors", "on_air_date", "last_updated"],
    "sectors": ["sector_id", "site_id", "sector_number", "azimuth"],
    "cells": ["cell_id", "sector_id", "technology", "band", "controller_id", "status"],
    "equipment": ["equipment_id", "site_id", "equipment_type", "vendor", "model",
                  "serial_number", "supported_technologies", "status"],
    "transmission": ["link_id", "site_id", "far_end_id", "medium", "capacity_mbps", "status"],
}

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
    Column("serial_number", String(40), nullable=False),  # sensitive: encrypted in Week 5
    Column("supported_technologies", String(20), nullable=False),
    Column("status", String(20), nullable=False),
    CheckConstraint("equipment_type IN ('Baseband', 'Radio Unit', 'Antenna')", name="ck_equipment_type"),
    CheckConstraint("status IN ('Active', 'Spare', 'Decommissioned')", name="ck_equipment_status"),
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

# --------------------------------------------------------------------------- app (users)

ROLES = ("Admin", "RAN Engineer", "Data Analyst", "Auditor", "Intern")

users = Table(
    "users", metadata,
    Column("user_id", Integer, Identity(), primary_key=True),
    Column("username", String(50), nullable=False, unique=True),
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
    CheckConstraint("role IN ('Admin', 'RAN Engineer', 'Data Analyst', 'Auditor', 'Intern')",
                    name="ck_user_role"),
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

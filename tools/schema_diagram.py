"""Database diagrams drawn from the schema code, so they can never drift from the real tables.

    python -m tools.schema_diagram          # writes docs/img/database_core.mmd and database_workflow.mmd

The Mermaid sources are rendered to SVG and PNG with the Mermaid command line (mmdc). A test fails if
a committed source no longer matches app/schema.py, so a changed table means a redrawn diagram.

* database_core.mmd: the trusted RAN data model (`core`), every column; encrypted fields marked.
* database_workflow.mmd: how a batch moves through the workflow and the evidence it leaves (`staging`,
  `app`, `audit`); keys and the most telling columns only. Dashed lines are links kept by the code, not
  by a foreign key (a seal names its publication; a security finding names the events it is based on).
"""
from pathlib import Path

from app.schema import ENCRYPTED_FIELDS, metadata

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "img"
CORE = ("controllers", "sites", "sectors", "cells", "equipment", "transmission")
TYPES = {"String": "varchar", "Text": "text", "Integer": "int", "BigInteger": "bigint", "SmallInteger": "smallint",
         "Numeric": "numeric", "Date": "date", "DateTime": "timestamp", "Boolean": "bool", "JSON": "json"}

# Workflow tables and the columns that tell their story (keys are always shown)
WORKFLOW = {
    "staging.load_batch": ["source", "loaded_by", "row_count"],
    "staging.sites": ["site_id", "site_name"],
    "app.validation_run": ["kind", "issue_count", "catalogue_sha256"],
    "app.validation_issue": ["rule_id", "severity", "record_id"],
    "app.correction_request": ["proposed_by", "decided_by", "status"],
    "app.publication": ["published_by", "records_published", "records_held_back"],
    "app.publication_holdback": ["record_id", "reasons"],
    "app.anomaly_run": ["anomaly_count", "sites_high"],
    "app.anomaly": ["detector_id", "score", "status"],
    "app.users": ["username", "role", "password_hash"],
    "app.revoked_tokens": ["expires_at"],
    "app.security_finding": ["detector_id", "subject", "first_event_id", "last_event_id", "status"],
    "audit.integrity_seal": ["table_name", "record_id", "publication_id", "digest"],
    "audit.integrity_check": ["checked_at", "mismatched", "missing"],
    "audit.integrity_alert": ["record_id", "kind"],
    "audit.audit_event": ["event_type", "username", "prev_hash", "event_hash"],
    "audit.chain_anchor": ["last_event_id", "last_hash"],
}
# Links the code keeps without a foreign key (shown dashed)
LOGICAL = [("app.publication", "audit.integrity_seal", "sealed as"),
           ("audit.audit_event", "app.security_finding", "evidence of"),
           ("audit.audit_event", "audit.chain_anchor", "head anchored in")]


def entity(fullname: str) -> str:
    return fullname.replace(".", "_")


def kind(column) -> str:
    return TYPES.get(type(column.type).__name__, "text")


def attribute(table, column) -> str:
    keys = ["PK"] if column.primary_key else []
    keys += ["FK"] if column.foreign_keys else []
    note = ""
    if column.name in ENCRYPTED_FIELDS.get(table.name, ()):
        note = ' "encrypted"'
    elif column.name == "password_hash":
        note = ' "Argon2id"'
    elif column.name in ("prev_hash", "event_hash", "digest"):
        note = ' "HMAC-SHA256"'
    return f"        {kind(column)} {column.name}{' ' + ','.join(keys) if keys else ''}{note}"


def relations(tables) -> list:
    names = {t.fullname for t in tables}
    lines = []
    for table in tables:
        for column in table.columns:
            for fk in column.foreign_keys:
                parent = fk.column.table.fullname
                if parent in names:
                    lines.append(f"    {entity(parent)} ||--o{{ {entity(table.fullname)} : \"{column.name}\"")
    return sorted(set(lines))


def core_diagram() -> str:
    tables = [metadata.tables[f"core.{name}"] for name in CORE]
    lines = ["erDiagram"]
    for table in tables:
        lines.append(f"    {entity(table.fullname)} {{")
        lines += [attribute(table, column) for column in table.columns]
        lines.append("    }")
    return "\n".join(lines + relations(tables)) + "\n"


def workflow_diagram() -> str:
    tables = [metadata.tables[name] for name in WORKFLOW]
    lines = ["erDiagram"]
    for table in tables:
        shown = [c for c in table.columns if c.primary_key or c.foreign_keys or c.name in WORKFLOW[table.fullname]]
        lines.append(f"    {entity(table.fullname)} {{")
        lines += [attribute(table, column) for column in shown]
        lines.append("    }")
    lines += relations(tables)
    lines += [f"    {entity(a)} ||..o{{ {entity(b)} : \"{label}\"" for a, b, label in LOGICAL]
    return "\n".join(lines) + "\n"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in (("database_core.mmd", core_diagram()), ("database_workflow.mmd", workflow_diagram())):
        (OUT / name).write_text(text, encoding="utf-8")
        print(f"Written {OUT / name}")


if __name__ == "__main__":
    main()

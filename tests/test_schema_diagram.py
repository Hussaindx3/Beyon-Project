"""The database diagrams are drawn from the schema code: a changed table must mean a redrawn diagram."""
from app.schema import ENCRYPTED_FIELDS
from tools import schema_diagram


def test_committed_diagrams_match_the_schema():
    for name, text in (("database_core.mmd", schema_diagram.core_diagram()),
                       ("database_workflow.mmd", schema_diagram.workflow_diagram())):
        committed = (schema_diagram.OUT / name).read_text(encoding="utf-8")
        assert committed == text, f"{name} is out of date: run python -m tools.schema_diagram and render it again"


def test_core_diagram_shows_every_table_and_marks_encrypted_fields():
    text = schema_diagram.core_diagram()
    for table in schema_diagram.CORE:
        assert f"core_{table} {{" in text
    for table, fields in ENCRYPTED_FIELDS.items():
        if table in schema_diagram.CORE:
            for field in fields:
                assert f' {field} "encrypted"' in text
    assert "core_sites ||--o{ core_sectors" in text


def test_workflow_diagram_shows_the_evidence_links():
    text = schema_diagram.workflow_diagram()
    assert 'password_hash "Argon2id"' in text
    assert "app_publication ||..o{ audit_integrity_seal" in text
    assert "audit_audit_event ||..o{ app_security_finding" in text

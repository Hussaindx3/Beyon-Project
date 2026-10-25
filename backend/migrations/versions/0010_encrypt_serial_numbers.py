"""Encrypt serial numbers at rest (SR-09, threat model T-20, design change DC-14).

* core.equipment.serial_number becomes TEXT, because a ciphertext is longer than
  the 40 characters a clear serial number needed;
* serial numbers already stored in raw uploads, correction requests and the
  trusted records are encrypted in place with DATA_ENCRYPTION_KEY (AES-256-GCM,
  app/field_crypto.py). Integrity seals stay valid: a seal covers the record's
  content, not the form it is stored in;
* CHECK constraints then make the database refuse a clear-text serial number in
  any of these columns, whoever tries to write it.

The key is needed only if there are rows to encrypt; a new, empty database needs
none. The migration prints how many values it encrypted, never the values.
Downgrade decrypts them again (with the same key) and removes the constraints.

Revision ID: 0010
Revises: 0009
Create Date: 2026-10-04
"""
from alembic import op
import sqlalchemy as sa

from app.field_crypto import convert_existing
from app.schema import encrypted_only

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None

# The sensitive fields at this revision, written out so the migration does not change with the schema module
# (with the site fields of 0014 it failed on a new, empty database: F-22)
FIELDS = {"equipment": ("serial_number",)}
CORRECTION_RULE = ("NOT (table_name = 'equipment' AND field = 'serial_number') OR "
                   f"(({encrypted_only('old_value')}) AND ({encrypted_only('proposed_value')}))")


def upgrade() -> None:
    op.alter_column('equipment', 'serial_number', schema='core', type_=sa.Text(),
                    existing_type=sa.String(length=40), existing_nullable=False)

    counts = convert_existing(op.get_bind(), encrypt=True, fields=FIELDS)
    print("Encrypted existing serial numbers: " + ", ".join(f"{place}={n}" for place, n in counts.items()))

    op.create_check_constraint('ck_staging_equipment_serial_number_encrypted', 'equipment',
                               encrypted_only('serial_number'), schema='staging')
    op.create_check_constraint('ck_equipment_serial_encrypted', 'equipment',
                               encrypted_only('serial_number', nullable=False), schema='core')
    op.create_check_constraint('ck_correction_sensitive_encrypted', 'correction_request',
                               CORRECTION_RULE, schema='app')


def downgrade() -> None:
    op.drop_constraint('ck_correction_sensitive_encrypted', 'correction_request', schema='app', type_='check')
    op.drop_constraint('ck_equipment_serial_encrypted', 'equipment', schema='core', type_='check')
    op.drop_constraint('ck_staging_equipment_serial_number_encrypted', 'equipment', schema='staging', type_='check')
    counts = convert_existing(op.get_bind(), encrypt=False, fields=FIELDS)
    print("Decrypted serial numbers: " + ", ".join(f"{place}={n}" for place, n in counts.items()))
    op.alter_column('equipment', 'serial_number', schema='core', type_=sa.String(length=40),
                    existing_type=sa.Text(), existing_nullable=False)

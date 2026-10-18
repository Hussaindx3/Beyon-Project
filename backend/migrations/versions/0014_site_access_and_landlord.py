"""Site access information and landlord details, stored encrypted (mentor review of 4 Oct, DC-20).

* staging.sites and core.sites get three columns: access_info, landlord_name, landlord_phone;
* like serial numbers they are encrypted in the API (AES-256-GCM, app/field_crypto.py), and CHECK
  constraints make the database refuse them in clear text, whoever writes them;
* the rule that keeps a correction's old and proposed value encrypted now covers these fields too.

Records stored before this migration simply have no value yet (NULL): nothing needs encrypting,
and their integrity seals stay valid (app/sealing.py leaves empty later-added columns out).

Revision ID: 0014
Revises: 0013
Create Date: 2026-10-05
"""
from alembic import op
import sqlalchemy as sa

from app.schema import encrypted_only

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None

FIELDS = ('access_info', 'landlord_name', 'landlord_phone')
# Written out in full, so this migration does not change if the schema module changes later
NEW_CORRECTION_RULE = (
    "NOT ((table_name = 'equipment' AND field IN ('serial_number')) OR "
    "(table_name = 'sites' AND field IN ('access_info', 'landlord_name', 'landlord_phone'))) OR "
    "((old_value IS NULL OR old_value LIKE 'enc:v1:%') AND (proposed_value IS NULL OR proposed_value LIKE 'enc:v1:%'))")
OLD_CORRECTION_RULE = ("NOT (table_name = 'equipment' AND field = 'serial_number') OR "
                       f"(({encrypted_only('old_value')}) AND ({encrypted_only('proposed_value')}))")


def upgrade() -> None:
    for field in FIELDS:
        op.add_column('sites', sa.Column(field, sa.Text(), nullable=True), schema='staging')
        op.add_column('sites', sa.Column(field, sa.Text(), nullable=True), schema='core')
        op.create_check_constraint(f'ck_staging_sites_{field}_encrypted', 'sites', encrypted_only(field),
                                   schema='staging')
        op.create_check_constraint(f'ck_site_{field}_encrypted', 'sites', encrypted_only(field), schema='core')
    op.drop_constraint('ck_correction_sensitive_encrypted', 'correction_request', schema='app', type_='check')
    op.create_check_constraint('ck_correction_sensitive_encrypted', 'correction_request', NEW_CORRECTION_RULE,
                               schema='app')


def downgrade() -> None:
    op.drop_constraint('ck_correction_sensitive_encrypted', 'correction_request', schema='app', type_='check')
    op.create_check_constraint('ck_correction_sensitive_encrypted', 'correction_request', OLD_CORRECTION_RULE,
                               schema='app')
    for field in FIELDS:
        op.drop_constraint(f'ck_site_{field}_encrypted', 'sites', schema='core', type_='check')
        op.drop_constraint(f'ck_staging_sites_{field}_encrypted', 'sites', schema='staging', type_='check')
        op.drop_column('sites', field, schema='core')
        op.drop_column('sites', field, schema='staging')

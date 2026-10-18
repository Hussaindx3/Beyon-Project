"""Audit schema with integrity seals, checks and alerts (SR-06, SR-07, TC-07, TC-09).

The audit schema holds evidence. The API account may only add and read rows; a
trigger additionally refuses UPDATE, DELETE and TRUNCATE for everyone except a
superuser who first disables it, so evidence cannot be changed by mistake or by a
wrongly granted privilege (defence in depth).

Revision ID: 0008
Revises: 0007
Create Date: 2026-10-01
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None

TABLES = ('integrity_seal', 'integrity_check', 'integrity_alert')


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS audit")

    op.create_table(
        'integrity_seal',
        sa.Column('seal_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('publication_id', sa.BigInteger(), nullable=True),
        sa.Column('algorithm', sa.String(length=20), server_default='HMAC-SHA256', nullable=False),
        sa.Column('key_id', sa.String(length=20), nullable=False),
        sa.Column('digest', sa.String(length=64), nullable=False),
        sa.Column('sealed_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('seal_id'),
        schema='audit',
    )
    op.create_index('ix_seal_record', 'integrity_seal', ['table_name', 'record_id', 'seal_id'], schema='audit')

    op.create_table(
        'integrity_check',
        sa.Column('check_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('started_by', sa.String(length=50), nullable=False),
        sa.Column('checked_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('key_id', sa.String(length=20), nullable=False),
        sa.Column('records_checked', sa.Integer(), nullable=False),
        sa.Column('verified', sa.Integer(), nullable=False),
        sa.Column('mismatched', sa.Integer(), nullable=False),
        sa.Column('unsealed', sa.Integer(), nullable=False),
        sa.Column('missing', sa.Integer(), nullable=False),
        sa.Column('unknown_key', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('check_id'),
        schema='audit',
    )
    op.create_table(
        'integrity_alert',
        sa.Column('alert_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('check_id', sa.BigInteger(), nullable=True),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('kind', sa.String(length=20), nullable=False),
        sa.Column('detected_by', sa.String(length=50), nullable=False),
        sa.Column('detected_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint("kind IN ('mismatch', 'unsealed', 'missing', 'unknown_key')", name='ck_alert_kind'),
        sa.ForeignKeyConstraint(['check_id'], ['audit.integrity_check.check_id']),
        sa.PrimaryKeyConstraint('alert_id'),
        schema='audit',
    )
    op.create_index('ix_alert_check', 'integrity_alert', ['check_id', 'kind'], schema='audit')

    # Evidence is append-only, enforced by the database itself
    op.execute("""
        CREATE FUNCTION audit.refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit evidence cannot be changed or deleted (table %)', TG_TABLE_NAME
                USING ERRCODE = 'insufficient_privilege';
        END
        $$""")
    for table in TABLES:
        op.execute(f"CREATE TRIGGER {table}_no_change BEFORE UPDATE OR DELETE ON audit.{table} "
                   f"FOR EACH ROW EXECUTE FUNCTION audit.refuse_change()")
        op.execute(f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON audit.{table} "
                   f"FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change()")

    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT USAGE ON SCHEMA audit TO {}").format(role))
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON audit.integrity_seal, audit.integrity_check, "
                            "audit.integrity_alert TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA audit TO {}").format(role))


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table, schema='audit')
    op.execute("DROP FUNCTION IF EXISTS audit.refuse_change()")
    op.execute("DROP SCHEMA IF EXISTS audit")

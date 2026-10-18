"""Tamper-evident audit log: hash-chained events and chain anchors (SR-07, TC-08, F-04).

Revision ID: 0009
Revises: 0008
Create Date: 2026-10-01
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None

TABLES = ('audit_event', 'chain_anchor')


def upgrade() -> None:
    op.create_table(
        'audit_event',
        sa.Column('event_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('severity', sa.String(length=10), nullable=False),
        sa.Column('event_type', sa.String(length=40), nullable=False),
        sa.Column('username', sa.String(length=50), server_default='', nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('key_id', sa.String(length=20), nullable=False),
        sa.Column('prev_hash', sa.String(length=64), nullable=False),
        sa.Column('event_hash', sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint('event_id'),
        schema='audit',
    )
    op.create_index('ix_audit_event_type', 'audit_event', ['event_type', 'event_id'], schema='audit')
    op.create_table(
        'chain_anchor',
        sa.Column('anchor_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('last_event_id', sa.BigInteger(), nullable=False),
        sa.Column('last_hash', sa.String(length=64), nullable=False),
        sa.Column('event_count', sa.Integer(), nullable=False),
        sa.Column('anchored_by', sa.String(length=50), nullable=False),
        sa.Column('anchored_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('anchor_id'),
        schema='audit',
    )
    # Same protection as the other evidence tables (function created in 0008)
    for table in TABLES:
        op.execute(f"CREATE TRIGGER {table}_no_change BEFORE UPDATE OR DELETE ON audit.{table} "
                   f"FOR EACH ROW EXECUTE FUNCTION audit.refuse_change()")
        op.execute(f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON audit.{table} "
                   f"FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change()")

    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON audit.audit_event, audit.chain_anchor TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA audit TO {}").format(role))


def downgrade() -> None:
    op.drop_table('chain_anchor', schema='audit')
    op.drop_index('ix_audit_event_type', table_name='audit_event', schema='audit')
    op.drop_table('audit_event', schema='audit')

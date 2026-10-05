"""Security behaviour findings from the audit log, with triage by an Auditor (W6).

A finding is evidence of what the analysis reported: the API may add and read
findings and may change only their triage columns (status, who, when, why). The
same finding is never stored twice (unique fingerprint), and nobody may triage a
finding about themselves (a database constraint, on top of the API check).

Revision ID: 0013
Revises: 0012
Create Date: 2026-10-05
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'security_finding',
        sa.Column('finding_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('fingerprint', sa.String(length=32), nullable=False),
        sa.Column('detector_id', sa.String(length=10), nullable=False),
        sa.Column('detector_name', sa.String(length=60), nullable=False),
        sa.Column('score', sa.SmallInteger(), nullable=False),
        sa.Column('subject', sa.String(length=50), nullable=False),
        sa.Column('first_event_id', sa.BigInteger(), nullable=False),
        sa.Column('last_event_id', sa.BigInteger(), nullable=False),
        sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('found_by', sa.String(length=50), nullable=False),
        sa.Column('found_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='open', nullable=False),
        sa.Column('triaged_by', sa.String(length=50), nullable=True),
        sa.Column('triaged_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('triage_note', sa.Text(), nullable=True),
        sa.CheckConstraint("status IN ('open', 'confirmed', 'false_positive')", name='ck_finding_status'),
        sa.CheckConstraint('score BETWEEN 1 AND 100', name='ck_finding_score'),
        sa.CheckConstraint('triaged_by IS NULL OR triaged_by <> subject', name='ck_finding_not_own'),
        sa.PrimaryKeyConstraint('finding_id'),
        sa.UniqueConstraint('fingerprint'),
        schema='app',
    )
    op.create_index('ix_finding_subject', 'security_finding', ['subject', 'occurred_at'], schema='app')

    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE (status, triaged_by, triaged_at, triage_note) "
                            "ON app.security_finding TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))


def downgrade() -> None:
    op.drop_index('ix_finding_subject', table_name='security_finding', schema='app')
    op.drop_table('security_finding', schema='app')

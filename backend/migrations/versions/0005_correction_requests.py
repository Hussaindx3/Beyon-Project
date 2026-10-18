"""Correction requests with the four-eyes rule; validation runs on corrected data.

Revision ID: 0005
Revises: 0004
Create Date: 2026-09-29
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('validation_run', sa.Column('kind', sa.String(length=10), server_default='raw', nullable=False),
                  schema='app')
    op.add_column('validation_run', sa.Column('corrections_applied', sa.Integer(), server_default='0',
                                              nullable=False), schema='app')
    op.create_check_constraint('ck_run_kind', 'validation_run', "kind IN ('raw', 'corrected')", schema='app')

    op.create_table(
        'correction_request',
        sa.Column('request_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('batch_id', sa.BigInteger(), nullable=False),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('action', sa.String(length=10), nullable=False),
        sa.Column('field', sa.Text(), server_default='', nullable=False),
        sa.Column('old_value', sa.Text(), nullable=True),
        sa.Column('proposed_value', sa.Text(), nullable=True),
        sa.Column('source_reference', sa.Text(), nullable=False),
        sa.Column('justification', sa.Text(), nullable=False),
        sa.Column('issue_id', sa.BigInteger(), nullable=True),
        sa.Column('proposed_by', sa.String(length=50), nullable=False),
        sa.Column('proposed_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('status', sa.String(length=10), server_default='pending', nullable=False),
        sa.Column('decided_by', sa.String(length=50), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('decision_note', sa.Text(), nullable=True),
        sa.CheckConstraint("action IN ('update', 'exclude', 'rename')", name='ck_correction_action'),
        sa.CheckConstraint("status IN ('pending', 'approved', 'rejected')", name='ck_correction_status'),
        sa.CheckConstraint('decided_by IS NULL OR decided_by <> proposed_by', name='ck_correction_four_eyes'),
        sa.ForeignKeyConstraint(['batch_id'], ['staging.load_batch.batch_id']),
        sa.ForeignKeyConstraint(['issue_id'], ['app.validation_issue.issue_id']),
        sa.PrimaryKeyConstraint('request_id'),
        schema='app',
    )
    op.create_index('ix_correction_batch_status', 'correction_request', ['batch_id', 'status'], schema='app')

    # A proposal cannot be edited after it is submitted: the API may only record the decision.
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE (status, decided_by, decided_at, decision_note) "
                            "ON app.correction_request TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))


def downgrade() -> None:
    op.drop_index('ix_correction_batch_status', table_name='correction_request', schema='app')
    op.drop_table('correction_request', schema='app')
    op.drop_constraint('ck_run_kind', 'validation_run', schema='app')
    op.drop_column('validation_run', 'corrections_applied', schema='app')
    op.drop_column('validation_run', 'kind', schema='app')

"""Validation runs and the issues they found.

Revision ID: 0004
Revises: 0003
Create Date: 2026-09-29
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'validation_run',
        sa.Column('run_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('batch_id', sa.BigInteger(), nullable=False),
        sa.Column('started_by', sa.String(length=50), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('as_of', sa.Date(), nullable=False),
        sa.Column('catalogue_version', sa.String(length=20), nullable=False),
        sa.Column('catalogue_sha256', sa.String(length=64), nullable=False),
        sa.Column('issue_count', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['batch_id'], ['staging.load_batch.batch_id']),
        sa.PrimaryKeyConstraint('run_id'),
        schema='app',
    )
    op.create_table(
        'validation_issue',
        sa.Column('issue_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('run_id', sa.BigInteger(), nullable=False),
        sa.Column('rule_id', sa.String(length=10), nullable=False),
        sa.Column('rule_name', sa.String(length=80), nullable=False),
        sa.Column('dimension', sa.String(length=30), nullable=False),
        sa.Column('severity', sa.String(length=10), nullable=False),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('field', sa.Text(), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('action', sa.Text(), nullable=False),
        sa.Column('related_id', sa.Text(), server_default='', nullable=False),
        sa.Column('status', sa.String(length=20), server_default='Open', nullable=False),
        sa.CheckConstraint("severity IN ('High', 'Medium', 'Low')", name='ck_issue_severity'),
        sa.CheckConstraint("status IN ('Open', 'Resolved', 'Accepted')", name='ck_issue_status'),
        sa.ForeignKeyConstraint(['run_id'], ['app.validation_run.run_id']),
        sa.PrimaryKeyConstraint('issue_id'),
        schema='app',
    )
    op.create_index('ix_issue_run_rule', 'validation_issue', ['run_id', 'rule_id'], schema='app')

    # Runs are a record of what happened: the API may add them but never change them.
    # Issues may later change status (Open -> Resolved) through the correction workflow.
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON app.validation_run TO {}").format(role))
        cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE (status) ON app.validation_issue TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))


def downgrade() -> None:
    op.drop_index('ix_issue_run_rule', table_name='validation_issue', schema='app')
    op.drop_table('validation_issue', schema='app')
    op.drop_table('validation_run', schema='app')

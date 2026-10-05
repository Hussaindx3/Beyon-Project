"""Anomaly detection runs and findings, with triage (W6).

Runs and findings are evidence of what the detectors reported: the API may add and
read them, and may change only the triage columns of a finding (status, who, when,
why). The score, message and record of a finding can never be rewritten, and
nothing can be deleted.

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-04
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'anomaly_run',
        sa.Column('run_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('batch_id', sa.BigInteger(), nullable=False),
        sa.Column('started_by', sa.String(length=50), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('catalogue_version', sa.String(length=20), nullable=False),
        sa.Column('catalogue_sha256', sa.String(length=64), nullable=False),
        sa.Column('corrections_applied', sa.Integer(), nullable=False),
        sa.Column('records_compared', sa.Integer(), nullable=False),
        sa.Column('anomaly_count', sa.Integer(), nullable=False),
        sa.Column('by_detector', sa.JSON(), nullable=False),
        sa.Column('sites_high', sa.Integer(), nullable=False),
        sa.Column('sites_medium', sa.Integer(), nullable=False),
        sa.Column('sites_low', sa.Integer(), nullable=False),
        sa.Column('batch_flags', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['batch_id'], ['staging.load_batch.batch_id']),
        sa.PrimaryKeyConstraint('run_id'),
        schema='app',
    )
    op.create_table(
        'anomaly',
        sa.Column('anomaly_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('run_id', sa.BigInteger(), nullable=False),
        sa.Column('detector_id', sa.String(length=10), nullable=False),
        sa.Column('detector_name', sa.String(length=60), nullable=False),
        sa.Column('score', sa.SmallInteger(), nullable=False),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('site_id', sa.Text(), nullable=True),
        sa.Column('related_id', sa.Text(), server_default='', nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=20), server_default='open', nullable=False),
        sa.Column('triaged_by', sa.String(length=50), nullable=True),
        sa.Column('triaged_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('triage_note', sa.Text(), nullable=True),
        sa.CheckConstraint("status IN ('open', 'confirmed', 'false_positive')", name='ck_anomaly_status'),
        sa.CheckConstraint('score BETWEEN 1 AND 100', name='ck_anomaly_score'),
        sa.ForeignKeyConstraint(['run_id'], ['app.anomaly_run.run_id']),
        sa.PrimaryKeyConstraint('anomaly_id'),
        schema='app',
    )
    op.create_index('ix_anomaly_run_detector', 'anomaly', ['run_id', 'detector_id'], schema='app')

    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON app.anomaly_run TO {}").format(role))
        cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE (status, triaged_by, triaged_at, triage_note) "
                            "ON app.anomaly TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))


def downgrade() -> None:
    op.drop_index('ix_anomaly_run_detector', table_name='anomaly', schema='app')
    op.drop_table('anomaly', schema='app')
    op.drop_table('anomaly_run', schema='app')

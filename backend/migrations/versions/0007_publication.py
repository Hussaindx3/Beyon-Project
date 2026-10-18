"""Publication of reviewed, corrected data into core, with a held-back list.

Revision ID: 0007
Revises: 0006
Create Date: 2026-10-01
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None

CORE_TABLES = ('controllers', 'sites', 'sectors', 'cells', 'equipment', 'transmission')


def upgrade() -> None:
    # Every core record says which publication last wrote it (traceability to run, batch and rules).
    # ran_app already has INSERT and UPDATE on core, which covers the new column.
    for table in CORE_TABLES:
        op.add_column(table, sa.Column('last_publication_id', sa.BigInteger(), nullable=True), schema='core')

    op.create_table(
        'publication',
        sa.Column('publication_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('run_id', sa.BigInteger(), nullable=False),
        sa.Column('batch_id', sa.BigInteger(), nullable=False),
        sa.Column('published_by', sa.String(length=50), nullable=False),
        sa.Column('published_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('catalogue_version', sa.String(length=20), nullable=False),
        sa.Column('catalogue_sha256', sa.String(length=64), nullable=False),
        sa.Column('corrections_applied', sa.Integer(), nullable=False),
        sa.Column('records_published', sa.Integer(), nullable=False),
        sa.Column('records_held_back', sa.Integer(), nullable=False),
        sa.Column('by_table', sa.JSON(), nullable=False),
        sa.Column('held_back_reasons', sa.JSON(), nullable=False),
        sa.Column('metrics', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['run_id'], ['app.validation_run.run_id']),
        sa.PrimaryKeyConstraint('publication_id'),
        sa.UniqueConstraint('run_id'),
        schema='app',
    )
    op.create_table(
        'publication_holdback',
        sa.Column('holdback_id', sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column('publication_id', sa.BigInteger(), nullable=False),
        sa.Column('table_name', sa.String(length=20), nullable=False),
        sa.Column('record_id', sa.Text(), nullable=False),
        sa.Column('reasons', sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(['publication_id'], ['app.publication.publication_id']),
        sa.PrimaryKeyConstraint('holdback_id'),
        schema='app',
    )
    op.create_index('ix_holdback_publication_table', 'publication_holdback', ['publication_id', 'table_name'],
                    schema='app')

    # Publication records are evidence: the API may add them and read them, never change or delete them.
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON app.publication, app.publication_holdback TO {}").format(role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))


def downgrade() -> None:
    op.drop_index('ix_holdback_publication_table', table_name='publication_holdback', schema='app')
    op.drop_table('publication_holdback', schema='app')
    op.drop_table('publication', schema='app')
    for table in CORE_TABLES:
        op.drop_column(table, 'last_publication_id', schema='core')

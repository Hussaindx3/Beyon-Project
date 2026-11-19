"""Site sheets (DC-61): a sheet of new sites refused by another engineer.

A site sheet is an upload of one file with the site columns (load_batch.source 'site-sheet'). It is added to
the official data by its publication, which only an engineer other than the uploader may start; a refusal is
kept here. The API may add and read decisions, never change or delete one.

Revision ID: 0015
Revises: 0014
Create Date: 2026-11-19
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'site_sheet_decision',
        sa.Column('batch_id', sa.BigInteger(), nullable=False),
        sa.Column('decision', sa.String(length=10), nullable=False),
        sa.Column('decided_by', sa.Text(), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('note', sa.Text(), nullable=True),
        sa.CheckConstraint("decision IN ('rejected')", name='ck_site_sheet_decision'),
        sa.ForeignKeyConstraint(['batch_id'], ['staging.load_batch.batch_id']),
        sa.PrimaryKeyConstraint('batch_id'),
        schema='app',
    )
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON app.site_sheet_decision TO {}").format(role))


def downgrade() -> None:
    op.drop_table('site_sheet_decision', schema='app')

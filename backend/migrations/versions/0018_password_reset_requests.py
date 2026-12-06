""""Forgot your password?" (DC-68): a person asks on the sign-in page and an Admin answers in person.

A request names the account; its end (a temporary password was given, or the Admin dismissed it) is a second row.
Both tables are insert-only for the API: it may add and read rows, never change or delete one, as for the
account deletions (0016).

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-06
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'password_reset_request',
        sa.Column('request_id', sa.Integer(), sa.Identity(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('username', sa.String(length=50), nullable=False),
        sa.Column('requested_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['app.users.user_id']),
        sa.PrimaryKeyConstraint('request_id'),
        schema='app',
    )
    op.create_table(
        'password_reset_outcome',
        sa.Column('request_id', sa.Integer(), nullable=False),
        sa.Column('outcome', sa.String(length=10), nullable=False),
        sa.Column('decided_by', sa.String(length=50), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint("outcome IN ('reset', 'dismissed')", name='ck_reset_outcome'),
        sa.ForeignKeyConstraint(['request_id'], ['app.password_reset_request.request_id']),
        sa.PrimaryKeyConstraint('request_id'),
        schema='app',
    )
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        for table in ('password_reset_request', 'password_reset_outcome'):
            cur.execute(sql.SQL("GRANT SELECT, INSERT ON {} TO {}").format(sql.Identifier('app', table), role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))   # as 0004, 0016


def downgrade() -> None:
    op.drop_table('password_reset_outcome', schema='app')
    op.drop_table('password_reset_request', schema='app')

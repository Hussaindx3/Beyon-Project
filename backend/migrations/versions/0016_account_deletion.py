"""Deleting an account (DC-63): an Admin asks, two RAN Engineers approve.

The account's row stays (users.deleted_at is set), so the audit chain and every record that names it keep their
meaning and the name is never given to anyone else. The request and each decision are kept in two insert-only
tables: the API may add and read them, never change or delete one.

Revision ID: 0016
Revises: 0015
Create Date: 2026-11-23
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ran_app already has UPDATE on app.users, which covers the new column
    op.add_column('users', sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True), schema='app')
    op.create_table(
        'account_deletion',
        sa.Column('request_id', sa.Integer(), sa.Identity(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('username', sa.String(length=50), nullable=False),
        sa.Column('requested_by', sa.String(length=50), nullable=False),
        sa.Column('requested_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint('requested_by <> username', name='ck_deletion_not_own'),
        sa.ForeignKeyConstraint(['user_id'], ['app.users.user_id']),
        sa.PrimaryKeyConstraint('request_id'),
        schema='app',
    )
    op.create_table(
        'account_deletion_decision',
        sa.Column('request_id', sa.Integer(), nullable=False),
        sa.Column('decided_by', sa.String(length=50), nullable=False),
        sa.Column('decision', sa.String(length=10), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('requested_by', sa.String(length=50), nullable=False),
        sa.Column('username', sa.String(length=50), nullable=False),
        sa.CheckConstraint("decision IN ('approved', 'refused')", name='ck_deletion_decision'),
        sa.CheckConstraint('decided_by <> requested_by AND decided_by <> username',
                           name='ck_deletion_second_people'),
        sa.ForeignKeyConstraint(['request_id'], ['app.account_deletion.request_id']),
        sa.PrimaryKeyConstraint('request_id', 'decided_by'),
        schema='app',
    )
    role = sql.Identifier(settings.app_db_user)
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        for table in ('account_deletion', 'account_deletion_decision'):
            cur.execute(sql.SQL("GRANT SELECT, INSERT ON {} TO {}").format(sql.Identifier('app', table), role))
        cur.execute(sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO {}").format(role))   # as 0004, 0012


def downgrade() -> None:
    op.drop_table('account_deletion_decision', schema='app')
    op.drop_table('account_deletion', schema='app')
    op.drop_column('users', 'deleted_at', schema='app')

"""Revoked tokens: IDs of access tokens that were logged out.

Revision ID: 0002
Revises: 0001
Create Date: 2026-09-27
"""
from alembic import op
import sqlalchemy as sa
from psycopg import sql

from app.config import settings

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'revoked_tokens',
        sa.Column('jti', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['app.users.user_id']),
        sa.PrimaryKeyConstraint('jti'),
        schema='app',
    )
    # The API may record and check revoked tokens, but never remove them
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON app.revoked_tokens TO {}")
                    .format(sql.Identifier(settings.app_db_user)))


def downgrade() -> None:
    op.drop_table('revoked_tokens', schema='app')

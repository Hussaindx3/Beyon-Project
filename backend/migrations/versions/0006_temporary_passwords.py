"""Temporary passwords must be changed at first sign-in and expire (threat model F-09).

Revision ID: 0006
Revises: 0005
Create Date: 2026-09-30
"""
from alembic import op
import sqlalchemy as sa

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ran_app already has UPDATE on app.users, which covers the new columns.
    # Existing accounts keep working: their passwords were already chosen, so the flag starts false.
    op.add_column('users', sa.Column('must_change_password', sa.Boolean(), server_default=sa.false(),
                                     nullable=False), schema='app')
    op.add_column('users', sa.Column('temp_password_expires_at', sa.DateTime(timezone=True), nullable=True),
                  schema='app')


def downgrade() -> None:
    op.drop_column('users', 'temp_password_expires_at', schema='app')
    op.drop_column('users', 'must_change_password', schema='app')

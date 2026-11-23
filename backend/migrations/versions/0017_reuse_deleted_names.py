"""A deleted account's name may be given to a new account (DC-66).

Before, every name was unique for ever (users_username_key). Now a name is unique among the accounts that are not
deleted: a new account may take the name of a deleted one, and it has its own ID. The deleted account's row stays,
so its history is still told apart by its ID and by the time it was deleted.

Revision ID: 0017
Revises: 0016
Create Date: 2026-11-23
"""
from alembic import op
from psycopg import sql

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


# the unique constraints on app.users (username) alone, whatever PostgreSQL named them (users_username_key)
FIND = """
SELECT c.conname FROM pg_constraint c
JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace
JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = 'username'
WHERE n.nspname = 'app' AND t.relname = 'users' AND c.contype = 'u' AND c.conkey = ARRAY[a.attnum]
"""


def upgrade() -> None:
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(FIND)
        for (name,) in cur.fetchall():
            cur.execute(sql.SQL("ALTER TABLE app.users DROP CONSTRAINT {}").format(sql.Identifier(name)))
    op.execute("CREATE UNIQUE INDEX uq_users_live_username ON app.users (username) WHERE deleted_at IS NULL")


def downgrade() -> None:
    # refused while two accounts share a name (one of them deleted): the old rule cannot hold then
    op.execute("DROP INDEX app.uq_users_live_username")
    op.execute("ALTER TABLE app.users ADD CONSTRAINT users_username_key UNIQUE (username)")

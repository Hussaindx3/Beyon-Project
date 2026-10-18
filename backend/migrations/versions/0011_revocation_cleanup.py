"""Clean-up of expired token revocations, guarded by the database (finding F-08).

The scheduled job removes the revocation entries of logged-out tokens that have
expired anyway (an expired token is refused by its own "exp" claim). For that
the API account gets DELETE on app.revoked_tokens, and a trigger makes sure the
privilege cannot be misused: deleting the entry of a token that is still valid
would bring a logged-out (possibly stolen) token back to life, so the database
refuses it, for every account. Entries can never be changed or truncated either.

Revision ID: 0011
Revises: 0010
Create Date: 2026-10-04
"""
from alembic import op
from psycopg import sql

from app.config import settings

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION app.guard_revoked_tokens() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND OLD.expires_at < now() THEN
                RETURN OLD;                       -- the token has expired: forgetting it is harmless
            END IF;
            RAISE EXCEPTION 'revocation of a token that is still valid cannot be removed or changed'
                USING ERRCODE = 'insufficient_privilege';
        END
        $$""")
    op.execute("CREATE TRIGGER revoked_tokens_guard BEFORE UPDATE OR DELETE ON app.revoked_tokens "
               "FOR EACH ROW EXECUTE FUNCTION app.guard_revoked_tokens()")
    op.execute("CREATE TRIGGER revoked_tokens_no_truncate BEFORE TRUNCATE ON app.revoked_tokens "
               "FOR EACH STATEMENT EXECUTE FUNCTION app.guard_revoked_tokens()")

    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("GRANT DELETE ON app.revoked_tokens TO {}").format(sql.Identifier(settings.app_db_user)))


def downgrade() -> None:
    raw = op.get_bind().connection.dbapi_connection
    with raw.cursor() as cur:
        cur.execute(sql.SQL("REVOKE DELETE ON app.revoked_tokens FROM {}").format(sql.Identifier(settings.app_db_user)))
    op.execute("DROP TRIGGER IF EXISTS revoked_tokens_no_truncate ON app.revoked_tokens")
    op.execute("DROP TRIGGER IF EXISTS revoked_tokens_guard ON app.revoked_tokens")
    op.execute("DROP FUNCTION IF EXISTS app.guard_revoked_tokens()")

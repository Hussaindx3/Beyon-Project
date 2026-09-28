"""Alembic environment: runs migrations with the ADMINISTRATOR account.

Only migrations use the administrator account, and only the one-off "migrate"
container is given its password. The running API uses the limited application
account (see app/db.py) and cannot run migrations.
"""
from alembic import context
from sqlalchemy import create_engine

from app.db import admin_url
from app.schema import metadata

target_metadata = metadata


def include_object(obj, name, type_, reflected, compare_to):
    """Ignore Alembic's own bookkeeping table when comparing models to the database."""
    return not (type_ == "table" and name == "alembic_version")


def run_migrations_online() -> None:
    engine = create_engine(admin_url())
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          include_schemas=True, include_object=include_object,
                          version_table_schema="public")
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()

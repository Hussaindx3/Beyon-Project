"""Alembic environment: runs migrations with the ADMINISTRATOR account.

Only migrations use the administrator account; the running API uses the
limited application account (see app/db.py).
"""
from alembic import context
from sqlalchemy import create_engine

from app.db import admin_url
from app.schema import metadata

target_metadata = metadata


def run_migrations_online() -> None:
    engine = create_engine(admin_url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          include_schemas=True, version_table_schema="public")
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()

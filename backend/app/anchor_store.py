"""Audit chain anchors in a separate database, for the free cloud host (HOSTING_OPTIONS.md, section 4).

In the lab the chain head is anchored to a file on its own Docker volume, which the database cannot reach
(app/audit.py). The free cloud host has no disk that survives a restart, so there each anchor goes instead to a
small second database at ANOTHER provider (Supabase), through an account that may only add and read anchors.
Someone who can change the main database (Neon) still cannot change or remove these copies, so cutting events
off the end of the chain is still found. The table and the account are created once by that database's owner
with infra/render/anchor_store.sql (insert-only: a trigger refuses changes and deletions).

Each anchor is stored as the same JSON line the file holds, and read back through the same parser, so the chain
check treats both the same way.

    python -m app.anchor_store count                       how many anchors the store holds
    python -m app.anchor_store import < chain_anchors.jsonl   copy the lab's anchor file in (once, when moving;
                                                           refused if the store already holds anchors)
"""
import json
import sys

from sqlalchemy import (BigInteger, Column, DateTime, Integer, MetaData, Table, Text, URL, create_engine, func, insert,
                        select)
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool

from app.config import settings

metadata = MetaData(schema="ran_anchor")
chain_anchor_copy = Table(
    "chain_anchor", metadata,
    Column("id", BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True),   # tests: SQLite
    Column("line", Text, nullable=False),
    Column("stored_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
)
MAX_LINE = 2000                     # the same limit as the table's CHECK constraint

_engine: Engine | None = None


def configured() -> bool:
    """True on the cloud host (ANCHOR_DB_HOST set); the lab uses the anchor file."""
    return bool(settings.anchor_db_host)


def engine() -> Engine:
    """The store's connection, made on first use. No pool: each anchor opens and closes its own connection."""
    global _engine
    if _engine is None:
        if settings.anchor_db_password is None:
            raise RuntimeError("ANCHOR_DB_PASSWORD is not set for this container")
        from app.db import tls_query
        url = URL.create("postgresql+psycopg", username=settings.anchor_db_user,
                         password=settings.anchor_db_password.get_secret_value(), host=settings.anchor_db_host,
                         port=settings.anchor_db_port, database=settings.anchor_db_name,
                         query=tls_query(settings.anchor_db_sslmode, settings.anchor_db_sslrootcert))
        _engine = create_engine(url, poolclass=NullPool, connect_args={"connect_timeout": 5})
    return _engine


def read_lines() -> list[str]:
    with engine().connect() as conn:
        return list(conn.execute(select(chain_anchor_copy.c.line).order_by(chain_anchor_copy.c.id)).scalars())


def write_line(line: str) -> None:
    if len(line) > MAX_LINE:
        raise ValueError("anchor line too long")
    with engine().begin() as conn:                      # committed before the caller goes on
        conn.execute(insert(chain_anchor_copy).values(line=line))


def count() -> int:
    with engine().connect() as conn:
        return conn.execute(select(func.count()).select_from(chain_anchor_copy)).scalar_one()


def import_lines(lines: list[str]) -> int:
    """Copy an anchor file in, in order, in one transaction. Every line must be a readable anchor."""
    lines = [line.strip() for line in lines if line.strip()]
    for number, line in enumerate(lines, start=1):
        try:
            item = json.loads(line)
            int(item["last_event_id"]), str(item["last_hash"])
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"line {number} is not a readable anchor; nothing was imported") from None
        if len(line) > MAX_LINE:
            raise ValueError(f"line {number} is too long; nothing was imported")
    with engine().begin() as conn:
        if conn.execute(select(func.count()).select_from(chain_anchor_copy)).scalar_one():
            raise ValueError("the store already holds anchors; nothing was imported")
        for line in lines:
            conn.execute(insert(chain_anchor_copy).values(line=line))
    return len(lines)


def main(argv: list[str]) -> int:
    if not configured():
        print("No anchor store is set (ANCHOR_DB_HOST): the lab keeps its anchors in a file.")
        return 1
    if argv == ["count"]:
        print(f"Anchors in the store: {count()}")
        return 0
    if argv == ["import"]:
        try:
            done = import_lines(sys.stdin.read().splitlines())
        except ValueError as problem:
            print(f"Import refused: {problem}")
            return 1
        print(f"Anchors imported: {done}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

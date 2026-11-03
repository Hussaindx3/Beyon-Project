"""A busy API (F-36, T-23): the audit chain has its own database connections, and a request that cannot get a
connection is answered 503 "try again", never a 500.

Seen in the ZAP scan of 3 Nov: requests held every connection of the pool (5 + 10) and each waited for one
more to write its security event into the audit chain, so everything stalled for 30 s, an event was lost and
requests failed with 500."""
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.pool import QueuePool

from app import audit
from app import db as lab_db
from app.db import get_connection
from app.main import app, security_log
from app.schema import audit_event, chain_anchor
from tests.test_auth import bearer, client, db, login  # noqa: F401  (shared fixtures)

ROOT = Path(__file__).resolve().parent.parent


def pool(tmp_path, size: int):
    """A real connection pool (as in the lab) on SQLite files, the audit area attached as in the tests' database."""
    engine = create_engine(f"sqlite:///{tmp_path / 'lab.db'}", poolclass=QueuePool, pool_size=size, max_overflow=0,
                           pool_timeout=0.5, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def attach(dbapi_connection, _):
        dbapi_connection.execute(f"ATTACH DATABASE '{tmp_path / 'audit.db'}' AS audit")

    audit_event.metadata.create_all(engine, tables=[audit_event, chain_anchor])
    return engine


def events(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(select(func.count()).select_from(audit_event)).scalar_one()


@pytest.fixture
def chain(monkeypatch):
    monkeypatch.setattr(security_log, "handlers", [audit.AuditChainHandler()])
    monkeypatch.setattr(security_log, "level", 20)


def test_sharing_the_requests_pool_loses_the_event_when_every_connection_is_held(tmp_path, monkeypatch, chain,
                                                                                  caplog):
    requests = pool(tmp_path, size=1)                     # the request holds the only connection
    monkeypatch.setattr(audit, "target_engine", requests)
    with requests.connect():
        security_log.info("request_rejected reason=invalid_input route=/x fields=y username=eng1")
    assert events(requests) == 0                          # waited for itself, then gave up: the event is gone
    assert any("audit_write_failed" in record.getMessage() for record in caplog.records)


def test_the_audit_chain_has_its_own_connections_so_the_event_is_written(tmp_path, monkeypatch, chain):
    requests, chain_pool = pool(tmp_path, size=1), pool(tmp_path, size=2)
    monkeypatch.setattr(audit, "target_engine", chain_pool)
    with requests.connect():
        security_log.info("request_rejected reason=invalid_input route=/x fields=y username=eng1")
    assert events(requests) == 1


def test_the_api_jobs_and_ids_import_write_the_chain_through_its_own_pool():
    assert lab_db.audit_engine is not lab_db.engine
    assert (lab_db.audit_engine.pool.size(), lab_db.audit_engine.pool._max_overflow) == (2, 0)
    for name in ("main.py", "jobs.py", "ids_import.py"):
        source = (ROOT / "backend" / "app" / name).read_text(encoding="utf-8")
        assert "audit.target_engine = audit_engine" in source and "audit.target_engine = engine" not in source


def test_no_free_connection_is_a_503_that_says_to_try_again(client, caplog):
    caplog.set_level("WARNING", logger="ran_security")
    token = login(client).json()["access_token"]

    def busy():
        raise PoolTimeout("QueuePool limit of size 5 overflow 10 reached")
        yield                                                   # a dependency with yield, like get_connection

    app.dependency_overrides[get_connection] = busy
    response = client.get("/sites", headers=bearer(token))
    assert response.status_code == 503 and response.headers["retry-after"] == "30"
    assert response.json() == {"detail": "The service is busy; try again in a minute"}
    assert "QueuePool" not in response.text
    assert any(r.getMessage() == "service_busy reason=database_pool route=/sites" for r in caplog.records)

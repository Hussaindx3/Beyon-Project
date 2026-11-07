"""Database connections.

Two accounts are used (principle of least privilege):
* the application account (ran_app) for everything the API does;
* the administrator account only for migrations that create tables and roles.
  Its password is given only to the one-off "migrate" container, never to the API.

SQLAlchemy is used for every query, so values are always sent as parameters
and never pasted into SQL text (this is what prevents SQL injection).
"""
from sqlalchemy import URL, create_engine
from sqlalchemy.pool import NullPool

from app.config import settings


def tls_query(sslmode: str, sslrootcert: str) -> dict:
    """libpq's TLS options, in the URL so that every engine (the migrations' too) uses them."""
    query = {"sslmode": sslmode}
    if sslrootcert:
        query["sslrootcert"] = sslrootcert
    return query


def make_url(user: str, password: str) -> URL:
    return URL.create(
        drivername="postgresql+psycopg",
        username=user,
        password=password,
        host=settings.postgres_host,
        port=settings.postgres_port,
        database=settings.postgres_db,
        query=tls_query(settings.postgres_sslmode, settings.postgres_sslrootcert),
    )


def pool_options(**pooled) -> dict:
    """The pool settings given, or none at all when connections must be closed after use (DB_POOLING=false)."""
    return pooled if settings.db_pooling else {"poolclass": NullPool}


app_url = make_url(settings.app_db_user, settings.app_db_password.get_secret_value())


def admin_url() -> URL:
    """Administrator connection, for migrations only (raises outside the migrate container)."""
    return make_url(*settings.admin_credentials())


# pool_pre_ping checks a connection is still alive before using it.
# connect_timeout stops a request from hanging if the database is down
# (without it, a request can wait minutes: an availability / DoS risk).
engine = create_engine(
    app_url,
    pool_pre_ping=True,
    **pool_options(),
    connect_args={"connect_timeout": 5},
)

# The audit chain's own connections (F-36). A request holds a connection from `engine` while it logs a
# security event, and the event is written at once (app/audit.py). Taken from the same pool, a busy API could
# hold every connection with requests that each waited for one more to log: everything stalled for the pool's
# 30 s, the event being written was lost, and requests failed meanwhile (seen in the ZAP scan of 3 Nov).
# One writer at a time (audit._chain_lock), so two connections are enough; it never waits for the requests.
audit_engine = create_engine(
    app_url,
    pool_pre_ping=True,
    **pool_options(pool_size=2, max_overflow=0, pool_timeout=10),
    connect_args={"connect_timeout": 5},
)


def get_connection():
    """FastAPI dependency: one database connection per request, always closed afterwards."""
    with engine.connect() as conn:
        yield conn

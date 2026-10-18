"""Database connections.

Two accounts are used (principle of least privilege):
* the application account (ran_app) for everything the API does;
* the administrator account only for migrations that create tables and roles.
  Its password is given only to the one-off "migrate" container, never to the API.

SQLAlchemy is used for every query, so values are always sent as parameters
and never pasted into SQL text (this is what prevents SQL injection).
"""
from sqlalchemy import URL, create_engine

from app.config import settings


def make_url(user: str, password: str) -> URL:
    return URL.create(
        drivername="postgresql+psycopg",
        username=user,
        password=password,
        host=settings.postgres_host,
        port=settings.postgres_port,
        database=settings.postgres_db,
    )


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
    connect_args={"connect_timeout": 5},
)


def get_connection():
    """FastAPI dependency: one database connection per request, always closed afterwards."""
    with engine.connect() as conn:
        yield conn

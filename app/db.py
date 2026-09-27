"""Database connection.

SQLAlchemy is used for every query, so values are always sent as parameters
and never pasted into SQL text (this is what prevents SQL injection).
"""
from sqlalchemy import URL, create_engine

from app.config import settings

database_url = URL.create(
    drivername="postgresql+psycopg",
    username=settings.postgres_user,
    password=settings.postgres_password.get_secret_value(),
    host=settings.postgres_host,
    port=settings.postgres_port,
    database=settings.postgres_db,
)

# pool_pre_ping checks a connection is still alive before using it.
# connect_timeout stops a request from hanging if the database is down
# (without it, a request can wait minutes: an availability / DoS risk).
engine = create_engine(
    database_url,
    pool_pre_ping=True,
    connect_args={"connect_timeout": 5},
)

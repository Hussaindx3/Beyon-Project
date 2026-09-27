"""Entry point of the RAN Data Security API."""
import logging

from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from app import auth
from app.config import settings
from app.db import engine

# Security events (logins, lockouts, rejected tokens) are written to the container log
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("ran_api")

app = FastAPI(
    title="RAN Data Security Framework",
    version="0.1.0",
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)
app.include_router(auth.router)


@app.get("/health")
def health() -> dict:
    """Shows that the API itself is running."""
    return {"status": "ok"}


@app.get("/health/db")
def health_db() -> dict:
    """Shows that the API can reach the database."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        # Full error goes to the server log only; the user gets a generic
        # message so no internal details (hosts, users, stack traces) leak.
        logger.exception("Database health check failed")
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"database": "ok"}

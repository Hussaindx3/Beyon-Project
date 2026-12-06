"""Entry point of the RAN Data Security API."""
import logging
import re

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import TimeoutError as PoolTimeout

from slowapi.errors import RateLimitExceeded

from app import (account_deletions, admin, anomalies, audit, auth, corrections, datasets, exports, file_scan,
                 guard_reports, integrity, password_resets, publications, security_monitor, sheets, site_sheets, sites,
                 validation)
from app.config import settings
from app.db import audit_engine, engine
from app.ratelimit import limiter, too_many_requests
from app.responses import UNAVAILABLE

# Security events (logins, lockouts, rejected tokens) are written to the container log
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("ran_api")
security_log = logging.getLogger("ran_security")

# Fail fast: the API must never start without its token key, record seal key, audit chain key
# or data encryption key
settings.jwt_signing_key()
settings.record_signing_key()
settings.audit_signing_key()
settings.data_encryption_secret()

# Every security event also goes into the tamper-evident audit chain in the database (F-04).
# The level is set here so the audit trail never depends on how logging is configured elsewhere.
security_log.setLevel(logging.INFO)
audit.target_engine = audit_engine                     # its own connections, never the requests' (F-36)
security_log.addHandler(audit.AuditChainHandler())

app = FastAPI(
    title="RAN Data Security Framework",
    version="0.1.0",
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, too_many_requests)
app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(account_deletions.router)
app.include_router(password_resets.public)
app.include_router(password_resets.router)
app.include_router(datasets.router)
app.include_router(validation.router)
app.include_router(corrections.router)
app.include_router(publications.router)
app.include_router(site_sheets.router)
app.include_router(sites.router)
app.include_router(integrity.router)
app.include_router(audit.router)
app.include_router(anomalies.router)
app.include_router(security_monitor.router)
app.include_router(exports.router)
app.include_router(sheets.router)
app.include_router(file_scan.router)
app.include_router(guard_reports.router)
app.add_middleware(datasets.UploadSizeLimit)


def openapi_with_file_pickers() -> dict:
    """The /docs page shows a file picker only for fields marked "format: binary".

    FastAPI describes uploaded files the OpenAPI 3.1 way (contentMediaType), which
    the bundled Swagger UI shows as plain text boxes; mark them as binary instead.
    """
    if app.openapi_schema:
        return app.openapi_schema
    schema = FastAPI.openapi(app)
    for component in schema.get("components", {}).get("schemas", {}).values():
        for prop in component.get("properties", {}).values():
            for target in (prop, prop.get("items", {})):
                if target.get("contentMediaType") == "application/octet-stream":
                    target.pop("contentMediaType")
                    target["format"] = "binary"
    app.openapi_schema = schema
    return schema


app.openapi = openapi_with_file_pickers

_REQUEST_PARTS = {"body", "query", "path", "header", "cookie"}


def _field_name(location: tuple) -> str:
    """Field path such as "username"; unexpected characters are replaced so logs cannot be forged."""
    name = ".".join(str(part) for part in location if part not in _REQUEST_PARTS) or "request"
    return re.sub(r"[^A-Za-z0-9_.]", "?", name)[:60]


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Reject invalid input without echoing it back (threat model F-02).

    FastAPI's default answer repeats every submitted value (including passwords)
    and the validation rules themselves. Here the client only learns which fields
    were wrong; the values are never returned or logged.
    """
    fields = sorted({_field_name(error["loc"]) for error in exc.errors()})
    route = getattr(request.scope.get("route"), "path", "unknown")  # route template, never raw user text
    security_log.info("request_rejected reason=invalid_input route=%s fields=%s", route, ",".join(fields))
    return JSONResponse(status_code=422, content={"detail": "Invalid request", "fields": fields})


@app.exception_handler(PoolTimeout)
async def service_busy(request: Request, exc: PoolTimeout) -> JSONResponse:
    """Every database connection was in use for 30 s (F-36): a clear 503 that says to try again, logged, instead
    of a 500 and a stack trace. Many of them in a short time are a sign of a flood (denial of service)."""
    route = getattr(request.scope.get("route"), "path", "unknown")  # route template, never raw user text
    security_log.warning("service_busy reason=database_pool route=%s", route)
    return JSONResponse(status_code=503, content={"detail": "The service is busy; try again in a minute"},
                        headers={"Retry-After": "30"})


@app.get("/health")
def health() -> dict:
    """Shows that the API itself is running."""
    return {"status": "ok"}


@app.get("/health/db", responses=UNAVAILABLE)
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

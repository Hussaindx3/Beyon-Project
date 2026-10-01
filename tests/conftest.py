"""Test settings: dummy values so the app can start without a real .env file."""
import os

os.environ.setdefault("POSTGRES_DB", "testdb")
os.environ.setdefault("POSTGRES_USER", "testuser")
os.environ.setdefault("POSTGRES_PASSWORD", "test-only-password")
os.environ.setdefault("APP_DB_PASSWORD", "test-only-app-password")
os.environ.setdefault("JWT_SECRET", "test-only-jwt-secret-with-at-least-32-characters")
os.environ.setdefault("RECORD_HMAC_KEY", "test-only-record-seal-key-with-at-least-32-chars")
os.environ.setdefault("POSTGRES_HOST", "127.0.0.1")
os.environ.setdefault("POSTGRES_PORT", "5999")  # nothing listens here, so the DB is "down"
os.environ.setdefault("LOGIN_RATE_LIMIT", "1000/minute")  # high for normal tests; the rate-limit test lowers it

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_rate_limits():
    """Every test starts with empty rate-limit counters."""
    from app.ratelimit import limiter
    limiter.reset()

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

import app.main as main
from app.main import app

client = TestClient(app)


def test_health_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_db_down_returns_generic_error(monkeypatch):
    # Simulate a database failure whose error message contains internal details
    class BrokenEngine:
        def connect(self):
            raise OperationalError(
                "SELECT 1", {}, Exception("connection refused: user testuser at 10.0.0.5:5432")
            )

    monkeypatch.setattr(main, "engine", BrokenEngine())

    response = client.get("/health/db")

    # The API must fail safely: status 503 and a generic message
    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}
    # ...and must not leak the internal details (user, IP address, port)
    for secret in ("testuser", "10.0.0.5", "5432"):
        assert secret not in response.text

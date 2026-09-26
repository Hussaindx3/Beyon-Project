from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_db_down_returns_generic_error():
    # The test database does not exist, so the check must fail safely:
    # status 503 and a generic message with no internal details.
    response = client.get("/health/db")
    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}
    assert "5999" not in response.text and "testuser" not in response.text

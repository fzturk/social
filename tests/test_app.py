from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_healthz() -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_login_and_dashboard_flow() -> None:
    response = client.get("/login")
    assert response.status_code == 200

    login_response = client.post(
        "/login",
        data={"email": "admin@local", "password": "SecureP@ssw0rd123!"},
        follow_redirects=False,
    )
    assert login_response.status_code == 303
    assert "session" in login_response.headers.get("set-cookie", "")

    dashboard_response = client.get("/dashboard", follow_redirects=False)
    assert dashboard_response.status_code == 200

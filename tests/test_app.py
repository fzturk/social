from fastapi.testclient import TestClient

from app.main import app, validate_password_policy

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


def test_login_requires_csrf_token() -> None:
    response = client.post(
        "/login",
        data={"email": "admin@local", "password": "SecureP@ssw0rd123!"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].endswith("/login?error=csrf")


def test_password_policy_rejects_weak_password() -> None:
    is_valid, reason = validate_password_policy("password123")
    assert is_valid is False
    assert "at least 12" in reason.lower()


def test_password_policy_accepts_strong_password() -> None:
    is_valid, reason = validate_password_policy("SecureP@ssw0rd123!")
    assert is_valid is True
    assert reason == ""


def test_invalid_csrf_token_is_rejected() -> None:
    response = client.post(
        "/login",
        data={"email": "admin@local", "password": "SecureP@ssw0rd123!", "csrf_token": "bad-token"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].endswith("/login?error=csrf")

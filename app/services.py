import re
import secrets
import time
from contextlib import closing
from typing import Any, Callable

from werkzeug.security import check_password_hash, generate_password_hash


def validate_email(email: str) -> bool:
    pattern = r'^[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|localhost|local)$'
    return bool(re.match(pattern, email))


def validate_password_policy(password: str) -> tuple[bool, str]:
    if len(password) < 12:
        return False, "Password must be at least 12 characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain an uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must contain a lowercase letter"
    if not re.search(r"\d", password):
        return False, "Password must contain a number"
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must contain a special character"
    return True, ""


class AuthService:
    def __init__(self, conn_factory: Callable[[], Any], session_store: dict[str, dict[str, Any]], csrf_generator: Callable[[str], str], email_validator: Callable[[str], bool]):
        self.conn_factory = conn_factory
        self.session_store = session_store
        self.csrf_generator = csrf_generator
        self.email_validator = email_validator

    def authenticate(self, email: str, password: str) -> tuple[bool, str | None, dict[str, Any] | None]:
        if not self.email_validator(email):
            return False, None, None
        with closing(self.conn_factory()) as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user:
            check_password_hash(generate_password_hash("dummy"), password)
            return False, None, None
        if not check_password_hash(user["password_hash"], password):
            return False, None, None
        token = secrets.token_urlsafe(32)
        csrf_token = self.csrf_generator(token)
        self.session_store[token] = {
            "user_id": user["id"],
            "created_at": time.time(),
            "csrf_token": csrf_token,
        }
        with closing(self.conn_factory()) as conn:
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at, csrf_token) VALUES (?, ?, ?, ?)",
                (token, user["id"], time.time(), csrf_token),
            )
            conn.commit()
        return True, token, dict(user)

    def get_session(self, token: str) -> dict[str, Any] | None:
        cached = self.session_store.get(token)
        if cached:
            return cached
        with closing(self.conn_factory()) as conn:
            row = conn.execute("SELECT token, user_id, created_at, csrf_token FROM sessions WHERE token = ?", (token,)).fetchone()
        if not row:
            return None
        data = {"user_id": row["user_id"], "created_at": row["created_at"], "csrf_token": row["csrf_token"]}
        self.session_store[token] = data
        return data

    def delete_session(self, token: str) -> None:
        self.session_store.pop(token, None)
        with closing(self.conn_factory()) as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()

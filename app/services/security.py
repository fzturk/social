"""Security utilities for authentication, authorization, and input validation."""

import html
import re
import secrets
import time
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

from app.core.config import SESSION_EXPIRATION_SECONDS
from app.models.database import get_connection


# In-memory session storage
SESSIONS: dict[str, dict[str, Any]] = {}

# CSRF token storage
CSRF_TOKENS: dict[str, str] = {}


def check_rate_limit(client_ip: str, rate_limit_store: dict[str, list[float]], window: int, max_requests: int) -> bool:
    """Check if the client IP has exceeded the rate limit."""
    current_time = time.time()
    if client_ip not in rate_limit_store:
        rate_limit_store[client_ip] = []
    
    # Clean old requests
    rate_limit_store[client_ip] = [
        t for t in rate_limit_store[client_ip] 
        if current_time - t < window
    ]
    
    if len(rate_limit_store[client_ip]) >= max_requests:
        return False
    
    rate_limit_store[client_ip].append(current_time)
    return True


def generate_csrf_token(session_id: str) -> str:
    """Generate a CSRF token for the given session."""
    token = secrets.token_urlsafe(32)
    CSRF_TOKENS[session_id] = token
    return token


def validate_csrf_token(session_id: str, token: str) -> bool:
    """Validate a CSRF token against the stored token."""
    if not session_id or not token:
        return False
    stored_token = CSRF_TOKENS.get(session_id)
    return stored_token and secrets.compare_digest(stored_token, token)


def sanitize_input(value: str) -> str:
    """Sanitize user input to prevent XSS attacks."""
    if not isinstance(value, str):
        return value
    return html.escape(value)


def validate_email(email: str) -> bool:
    """Validate email format."""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


def get_user_from_request(request: Any) -> dict[str, Any] | None:
    """Get the current user from the request session."""
    token = request.cookies.get("session")
    if not token:
        return None
    
    session_data = SESSIONS.get(token)
    if not session_data:
        return None
    
    # Check session expiration
    if time.time() - session_data.get("created_at", 0) > SESSION_EXPIRATION_SECONDS:
        del SESSIONS[token]
        return None
    
    user_id = session_data.get("user_id")
    if not user_id:
        return None
    
    with get_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(user) if user else None


def sign_in_user(email: str, password: str) -> tuple[bool, str | None, dict[str, Any] | None]:
    """Sign in a user with email and password."""
    if not validate_email(email):
        return False, None, None
    
    with get_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    
    if not user:
        # Timing attack prevention
        check_password_hash(generate_password_hash("dummy"), password)
        return False, None, None
    
    if not check_password_hash(user["password_hash"], password):
        return False, None, None
    
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {
        "user_id": user["id"],
        "created_at": time.time(),
        "csrf_token": generate_csrf_token(token)
    }
    return True, token, dict(user)


def is_admin(user: dict[str, Any] | None) -> bool:
    """Check if the user has admin privileges."""
    return bool(user and user.get("role") in {"admin", "owner"})


def log_action(actor_type: str, actor_id: str | int | None, action: str, 
               entity_type: str | None = None, entity_id: str | int | None = None, 
               details: str | None = None) -> None:
    """Log an action to the audit logs."""
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO audit_logs (actor_type, actor_id, action, entity_type, entity_id, details) VALUES (?, ?, ?, ?, ?, ?)",
            (actor_type, str(actor_id) if actor_id is not None else None, action, 
             entity_type, str(entity_id) if entity_id is not None else None, details),
        )
        conn.commit()

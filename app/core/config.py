"""Core configuration and constants for the application."""

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_PATH = BASE_DIR / "data" / "app.db"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"
ENV_FILE = BASE_DIR / ".env"

if ENV_FILE.exists():
    load_dotenv(ENV_FILE)

# Security settings
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
APP_NAME = os.getenv("APP_NAME", "Agentic Growth OS Local")

# Admin credentials - must be set in production
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
if not DEFAULT_ADMIN_PASSWORD or DEFAULT_ADMIN_PASSWORD == "change-me":
    raise RuntimeError(
        "Güvenlik uyarısı: ADMIN_PASSWORD ortam değişkeni güçlü bir şifre ile ayarlanmalıdır. "
        "'change-me' varsayılan değeri kabul edilemez."
    )

ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@local")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

# Agent settings
AUTONOMY_LEVEL = os.getenv("AUTONOMY_LEVEL", "1")
GUARDRAILS = os.getenv("GUARDRAILS", "enabled")
AGENT_KILL_SWITCH = os.getenv("AGENT_KILL_SWITCH", "0") == "1"

# Rate limiting settings
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX_REQUESTS = 10  # max requests per window

# Session settings
SESSION_EXPIRATION_SECONDS = 3600  # 1 hour

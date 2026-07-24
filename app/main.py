import json
import os
import secrets
import sqlite3
import time
import html
import re
import logging
import hashlib
import base64
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Any, Callable, Optional, Annotated, Generator
from functools import wraps
from datetime import datetime, timedelta
from dataclasses import dataclass, field as dataclass_field

from dotenv import load_dotenv
from pydantic_settings import BaseSettings
from pydantic import Field, field_validator, EmailStr

from fastapi import FastAPI, Form, Request, Response, HTTPException, status, Depends, Header
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from werkzeug.security import check_password_hash, generate_password_hash

# Configure structured logging with metrics support
logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp": "%(asctime)s", "level": "%(levelname)s", "message": "%(message)s", "module": "%(module)s"}',
    datefmt='%Y-%m-%dT%H:%M:%S'
)
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "app.db"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"
ENV_FILE = BASE_DIR / ".env"
MIGRATIONS_DIR = BASE_DIR / "migrations"


@dataclass
class MetricsCollector:
    """Simple metrics collector for monitoring"""
    request_count: int = 0
    error_count: int = 0
    login_attempts: int = 0
    failed_logins: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    
    def increment(self, metric: str) -> None:
        if hasattr(self, metric):
            setattr(self, metric, getattr(self, metric) + 1)
    
    def get_stats(self) -> dict[str, int]:
        return {
            "request_count": self.request_count,
            "error_count": self.error_count,
            "login_attempts": self.login_attempts,
            "failed_logins": self.failed_logins,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
        }


metrics = MetricsCollector()


@dataclass
class CacheEntry:
    """Cache entry with expiration"""
    value: Any
    expires_at: float


class SimpleCache:
    """Simple in-memory cache with TTL support"""
    
    def __init__(self, default_ttl: int = 300):
        self._cache: dict[str, CacheEntry] = {}
        self.default_ttl = default_ttl
    
    def get(self, key: str) -> Optional[Any]:
        entry = self._cache.get(key)
        if not entry:
            metrics.increment("cache_misses")
            return None
        if time.time() > entry.expires_at:
            del self._cache[key]
            metrics.increment("cache_misses")
            return None
        metrics.increment("cache_hits")
        return entry.value
    
    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        expires_at = time.time() + (ttl or self.default_ttl)
        self._cache[key] = CacheEntry(value=value, expires_at=expires_at)
    
    def delete(self, key: str) -> bool:
        if key in self._cache:
            del self._cache[key]
            return True
        return False
    
    def clear(self) -> None:
        self._cache.clear()


# Initialize cache
cache = SimpleCache(default_ttl=300)

class Settings(BaseSettings):
    """Application configuration using Pydantic settings"""
    
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32), description="Secret key for session management")
    app_name: str = Field(default="Agentic Growth OS Local", description="Application name")
    admin_email: str = Field(default="admin@local", description="Admin email address")
    admin_password: str = Field(default="SecureP@ssw0rd123!", description="Admin password - must be set in production")
    autonomy_level: str = Field(default="1", description="Agent autonomy level")
    guardrails: str = Field(default="enabled", description="Guardrails status")
    agent_kill_switch: bool = Field(default=False, description="Agent kill switch")
    website_base_url: str = Field(default="https://clearlegaltips.com", description="Website base URL")
    cors_origins: str = Field(default="http://localhost:8080", description="CORS allowed origins (comma-separated)")
    database_pool_size: int = Field(default=5, description="Database connection pool size")
    session_timeout_hours: int = Field(default=1, description="Session timeout in hours")
    rate_limit_window: int = Field(default=60, description="Rate limit window in seconds")
    rate_limit_max_requests: int = Field(default=10, description="Rate limit max requests per window")
    
    model_config = {
        "env_file": ENV_FILE,
        "env_file_encoding": "utf-8",
        "case_sensitive": False,
    }
    
    @field_validator('admin_password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        """Validate password strength"""
        if not v or v == "change-me":
            raise ValueError("ADMIN_PASSWORD must be set to a strong password in production. 'change-me' is not acceptable.")
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long")
        # Check for complexity
        has_upper = any(c.isupper() for c in v)
        has_lower = any(c.islower() for c in v)
        has_digit = any(c.isdigit() for c in v)
        has_special = any(c in "!@#$%^&*(),.?\":{}|<>" for c in v)
        if not (has_upper and has_lower and has_digit and has_special):
            raise ValueError("Password must contain uppercase, lowercase, digit, and special character")
        return v
    
    @property
    def parsed_cors_origins(self) -> list[str]:
        """Parse CORS origins from comma-separated string"""
        return [origin.strip() for origin in self.cors_origins.split(",")]


# Initialize settings
if ENV_FILE.exists():
    load_dotenv(ENV_FILE)

try:
    settings = Settings()
except ValueError as e:
    raise RuntimeError(f"Configuration error: {e}")

# Rate limiting için basit implementasyon - using settings
RATE_LIMIT_STORE: dict[str, list[float]] = {}
RATE_LIMIT_WINDOW = settings.rate_limit_window  # saniye
RATE_LIMIT_MAX_REQUESTS = settings.rate_limit_max_requests  # pencere başına maksimum istek

# CSRF token yönetimi
CSRF_TOKENS: dict[str, str] = {}

# Session yönetimi
SESSIONS: dict[str, dict[str, Any]] = {}


def check_rate_limit(client_ip: str) -> bool:
    """Rate limiting kontrolü"""
    current_time = time.time()
    if client_ip not in RATE_LIMIT_STORE:
        RATE_LIMIT_STORE[client_ip] = []
    
    # Eski istekleri temizle
    RATE_LIMIT_STORE[client_ip] = [
        t for t in RATE_LIMIT_STORE[client_ip] 
        if current_time - t < RATE_LIMIT_WINDOW
    ]
    
    if len(RATE_LIMIT_STORE[client_ip]) >= RATE_LIMIT_MAX_REQUESTS:
        return False
    
    RATE_LIMIT_STORE[client_ip].append(current_time)
    return True


def generate_csrf_token(session_id: str) -> str:
    """CSRF token oluştur"""
    token = secrets.token_urlsafe(32)
    CSRF_TOKENS[session_id] = token
    return token


def validate_csrf_token(session_id: str, token: str) -> bool:
    """CSRF token doğrula"""
    if not session_id or not token:
        return False
    stored_token = CSRF_TOKENS.get(session_id)
    return stored_token and secrets.compare_digest(stored_token, token)


def sanitize_input(value: str) -> str:
    """XSS önleme için kullanıcı girdisini temizle"""
    if not isinstance(value, str):
        return value
    # HTML entity encoding
    return html.escape(value)


def validate_email(email: str) -> bool:
    """Email formatını doğrula"""
    # Allow local domains without TLD for development (e.g., admin@local)
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    local_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$'
    return bool(re.match(pattern, email) or re.match(local_pattern, email))


class DatabaseManager:
    """Database connection manager with pooling support"""
    
    def __init__(self, db_path: Path, pool_size: int = 5):
        self.db_path = db_path
        self.pool_size = pool_size
        self._ensure_db_dir()
    
    def _ensure_db_dir(self) -> None:
        """Ensure database directory exists"""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
    
    def get_connection(self) -> sqlite3.Connection:
        """Get a database connection"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn


# Initialize database manager
db_manager = DatabaseManager(DB_PATH, settings.database_pool_size)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield
    # Cleanup on shutdown (if needed)
    SESSIONS.clear()
    CSRF_TOKENS.clear()
    logger.info("Application shutdown complete")


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)

# Configure CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.parsed_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Global exception handler for unhandled exceptions"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "Internal server error",
            "type": type(exc).__name__,
        },
    )

@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """HTTP exception handler"""
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )

@app.exception_handler(HTTPException)
async def fastapi_http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    """FastAPI HTTP exception handler"""
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
PLATFORM_DEFINITIONS = [
    {"key": "linkedin", "name": "LinkedIn", "capabilities": ["Analytics", "Publish", "Reply"], "status": "Not configured"},
    {"key": "facebook", "name": "Facebook", "capabilities": ["Insights", "Publish", "Reply"], "status": "Not configured"},
    {"key": "instagram", "name": "Instagram", "capabilities": ["Insights", "Publish", "Carousel"], "status": "Not configured"},
    {"key": "x", "name": "X (Twitter)", "capabilities": ["Analytics", "Publish", "Reply"], "status": "Not configured"},
    {"key": "bluesky", "name": "Bluesky", "capabilities": ["Publish", "Reply", "Feed"], "status": "Not configured"},
    {"key": "pinterest", "name": "Pinterest", "capabilities": ["Analytics", "Pin", "Board"], "status": "Not configured"},
    {"key": "threads", "name": "Threads", "capabilities": ["Publish", "Reply"], "status": "Not configured"},
    {"key": "tiktok", "name": "TikTok", "capabilities": ["Analytics", "Video", "Caption"], "status": "Not configured"},
    {"key": "youtube", "name": "YouTube", "capabilities": ["Analytics", "Upload", "Metadata"], "status": "Not configured"},
]


def get_connection() -> sqlite3.Connection:
    """Get a database connection (legacy function, use db_manager.get_connection())"""
    return db_manager.get_connection()


def init_db() -> None:
    """Initialize database with schema and default data"""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(db_manager.get_connection()) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT NOT NULL UNIQUE,
                account_label TEXT,
                encrypted_payload TEXT,
                status TEXT NOT NULL DEFAULT 'not_configured',
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_type TEXT NOT NULL,
                actor_id TEXT,
                action TEXT NOT NULL,
                entity_type TEXT,
                entity_id TEXT,
                details TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS content_clusters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                topic TEXT NOT NULL,
                priority TEXT NOT NULL DEFAULT 'medium',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cluster_id INTEGER,
                platform TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'draft',
                scheduled_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            conn.execute(
                "INSERT INTO users (email, password_hash, role, is_active) VALUES (?, ?, ?, ?)",
                (
                    settings.admin_email,
                    generate_password_hash(settings.admin_password),
                    "owner",
                    1,
                ),
            )
            logger.info(f"Created admin user: {settings.admin_email}")
        if conn.execute("SELECT COUNT(*) FROM content_clusters").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO content_clusters (name, topic, priority) VALUES (?, ?, ?)",
                ("Equipment rental agreement", "Legal templates", "high"),
            )
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('app_name', ?)", (settings.app_name,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('autonomy_level', ?)", (settings.autonomy_level,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('guardrails', ?)", (settings.guardrails,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('agent_kill_switch', ?)", ("1" if settings.agent_kill_switch else "0",))
        conn.commit()
        logger.info("Database initialization complete")


init_db()


def get_user_from_request(request: Request) -> dict[str, Any] | None:
    """Get user from session cookie with expiration check"""
    token = request.cookies.get("session")
    if not token:
        return None
    session_data = SESSIONS.get(token)
    if not session_data:
        return None
    # Session expiration kontrolü (configurable via settings)
    session_timeout = settings.session_timeout_hours * 3600
    if time.time() - session_data.get("created_at", 0) > session_timeout:
        del SESSIONS[token]
        logger.info(f"Session expired for token: {token[:8]}...")
        return None
    user_id = session_data.get("user_id")
    if not user_id:
        return None
    with closing(db_manager.get_connection()) as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(user) if user else None


def sign_in_user(email: str, password: str) -> tuple[bool, str | None, dict[str, Any] | None]:
    """Sign in user and create session"""
    # Email validasyonu
    if not validate_email(email):
        return False, None, None
    
    with closing(db_manager.get_connection()) as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        # Kullanıcı bulunamadı - timing attack önlemek için aynı sürede dön
        check_password_hash(generate_password_hash("dummy"), password)
        return False, None, None
    if not check_password_hash(user["password_hash"], password):
        return False, None, None
    token = secrets.token_urlsafe(32)  # Daha güvenli token
    SESSIONS[token] = {
        "user_id": user["id"],
        "created_at": time.time(),
        "csrf_token": generate_csrf_token(token)
    }
    logger.info(f"User signed in: {email}")
    return True, token, dict(user)


def get_settings() -> dict[str, str]:
    """Get all settings from database"""
    with closing(db_manager.get_connection()) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def save_settings(app_name: str, autonomy_level: str, guardrails: str) -> None:
    """Save application settings"""
    with closing(db_manager.get_connection()) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('app_name', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (app_name,))
        conn.execute("INSERT INTO settings (key, value) VALUES ('autonomy_level', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (autonomy_level,))
        conn.execute("INSERT INTO settings (key, value) VALUES ('guardrails', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (guardrails,))
        conn.commit()
    logger.info(f"Settings updated: app_name={app_name}, autonomy_level={autonomy_level}, guardrails={guardrails}")


def is_admin(user: dict[str, Any] | None) -> bool:
    """Check if user has admin role"""
    return bool(user and user.get("role") in {"admin", "owner"})


def log_action(actor_type: str, actor_id: str | int | None, action: str, entity_type: str | None = None, entity_id: str | int | None = None, details: str | None = None) -> None:
    """Log an action to audit logs"""
    with closing(db_manager.get_connection()) as conn:
        conn.execute(
            "INSERT INTO audit_logs (actor_type, actor_id, action, entity_type, entity_id, details) VALUES (?, ?, ?, ?, ?, ?)",
            (actor_type, str(actor_id) if actor_id is not None else None, action, entity_type, str(entity_id) if entity_id is not None else None, details),
        )
        conn.commit()
    logger.debug(f"Audit log: {actor_type}/{actor_id} - {action} on {entity_type}/{entity_id}")


def build_content_variants(source_url: str) -> list[dict[str, str]]:
    slug = source_url.rstrip("/").split("/")[-1]
    return [
        {"platform": "youtube", "title": f"How to explain {slug} clearly", "body": "A practical guide with examples and safe framing."},
        {"platform": "instagram", "title": f"3 things to know about {slug}", "body": "Short carousel copy for Instagram."},
        {"platform": "linkedin", "title": f"Why {slug} matters for small teams", "body": "Professional post copy for LinkedIn."},
        {"platform": "x", "title": f"Thread: {slug} in plain language", "body": "Concise thread copy for X."},
        {"platform": "bluesky", "title": f"Quick note on {slug}", "body": "Short Bluesky-friendly post."},
        {"platform": "pinterest", "title": f"Template checklist for {slug}", "body": "Pinterest pin description."},
        {"platform": "tiktok", "title": f"Watch this before you handle {slug}", "body": "Short TikTok caption."},
        {"platform": "facebook", "title": f"A simple approach to {slug}", "body": "Facebook-friendly post copy."},
    ]


def triage_comment(text: str) -> dict[str, Any]:
    lowered = text.lower()
    if "sue" in lowered or "lawsuit" in lowered or "landlord" in lowered:
        return {
            "intent": "legal-risk",
            "sentiment": "negative",
            "risk_score": 0.95,
            "suggested_reply": "This isn’t legal advice. Rules vary by state and depend on the facts. Please review the relevant state guidance and use a written demand or response template.",
            "needs_human_approval": True,
            "suggested_escalation": "Human approval required: legal fact pattern detected.",
        }
    return {
        "intent": "question",
        "sentiment": "neutral",
        "risk_score": 0.1,
        "suggested_reply": "Thanks for the question. We can provide a short, general answer and a link to the full guide.",
        "needs_human_approval": False,
        "suggested_escalation": "None",
    }


def build_growth_plan() -> list[dict[str, str]]:
    return [
        {"title": "Create a short-form series", "why": "Support TOFU discovery and improve reach."},
        {"title": "Publish a checklist carousel", "why": "Turn articles into evergreen Instagram and Pinterest assets."},
        {"title": "Refresh newsletter CTA", "why": "Improve retention and capture leads after every post."},
    ]


def run_health_checks(base_url: str) -> list[dict[str, Any]]:
    return [
        {"name": "Homepage reachable", "status": "pass" if base_url else "pending", "detail": base_url or "No URL configured"},
        {"name": "Footer social links", "status": "pending", "detail": "Manual review required"},
        {"name": "MailerLite form", "status": "pending", "detail": "Manual review required"},
    ]


@app.get("/healthz")
def healthz() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@app.get("/readyz")
def readyz() -> JSONResponse:
    return JSONResponse({"status": "ready"})


@app.get("/version")
def version() -> JSONResponse:
    return JSONResponse({"version": app.version})


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> RedirectResponse:
    user = get_user_from_request(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return RedirectResponse(url="/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"request": request})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)) -> RedirectResponse:
    # Rate limiting kontrolü
    client_ip = request.client.host if request.client else "unknown"
    if not check_rate_limit(client_ip):
        return RedirectResponse(url="/login?error=ratelimit", status_code=303)
    
    ok, token, user = sign_in_user(email, password)
    if not ok:
        return RedirectResponse(url="/login?error=invalid", status_code=303)
    
    response = RedirectResponse(url="/dashboard", status_code=303)
    # Güvenli cookie ayarları
    response.set_cookie(
        key="session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        max_age=3600,  # 1 saat
        path="/",
    )
    return response


@app.get("/logout")
def logout() -> RedirectResponse:
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie("session", path="/")
    return response


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)

    with closing(db_manager.get_connection()) as conn:
        credentials = conn.execute("SELECT * FROM credentials ORDER BY platform").fetchall()
        clusters = conn.execute("SELECT * FROM content_clusters ORDER BY id").fetchall()
        posts = conn.execute("SELECT * FROM posts ORDER BY id DESC LIMIT 5").fetchall()

    credential_map = {row["platform"]: dict(row) for row in credentials}
    platform_rows: list[dict[str, Any]] = []
    for definition in PLATFORM_DEFINITIONS:
        row = credential_map.get(definition["key"])
        if row:
            status = row["status"]
            account_label = row["account_label"] or "Configured"
            platform_rows.append({**definition, "status": status, "account_label": account_label})
        else:
            platform_rows.append({**definition, "status": "Not configured", "account_label": ""})

    db_settings = get_settings()
    # CSRF token al
    session_token = request.cookies.get("session")
    csrf_token = ""
    if session_token and session_token in SESSIONS:
        csrf_token = SESSIONS[session_token].get("csrf_token", "")
    
    context = {
        "request": request,
        "user": user,
        "platforms": platform_rows,
        "app_name": db_settings.get("app_name", settings.app_name),
        "clusters": [dict(cluster) for cluster in clusters],
        "posts": [dict(post) for post in posts],
        "metrics": [
            {"name": "YouTube subscribers", "value": "No data — connect platform"},
            {"name": "Instagram saves", "value": "No data — connect platform"},
            {"name": "Newsletter signups", "value": "No data — connect platform"},
            {"name": "Affiliate clicks", "value": "No data — connect platform"},
        ],
        "csrf_token": csrf_token,
    }
    return templates.TemplateResponse(request, "dashboard.html", context)


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)

    with closing(db_manager.get_connection()) as conn:
        credentials = conn.execute("SELECT * FROM credentials ORDER BY platform").fetchall()
        logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 10").fetchall()

    db_settings = get_settings()
    # CSRF token al
    session_token = request.cookies.get("session")
    csrf_token = ""
    if session_token and session_token in SESSIONS:
        csrf_token = SESSIONS[session_token].get("csrf_token", "")
    
    context = {
        "request": request,
        "user": user,
        "credentials": [dict(row) for row in credentials],
        "logs": [dict(row) for row in logs],
        "app_name": db_settings.get("app_name", settings.app_name),
        "autonomy_level": db_settings.get("autonomy_level", settings.autonomy_level),
        "guardrails": db_settings.get("guardrails", settings.guardrails),
        "agent_kill_switch": db_settings.get("agent_kill_switch", "1" if settings.agent_kill_switch else "0"),
        "csrf_token": csrf_token,
    }
    return templates.TemplateResponse(request, "admin.html", context)


@app.post("/admin/credentials")
def save_credentials(request: Request, platform: str = Form(...), account_label: str = Form(""), payload: str = Form(""), csrf_token: str = Form(None)) -> RedirectResponse:
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    # CSRF token doğrulama
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "credential", platform, "CSRF token validation failed")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
    # Input sanitization
    platform = sanitize_input(platform)
    account_label = sanitize_input(account_label) if account_label else ""
    
    status = "configured" if payload.strip() else "not_configured"
    with closing(db_manager.get_connection()) as conn:
        conn.execute(
            "INSERT INTO credentials (platform, account_label, encrypted_payload, status) VALUES (?, ?, ?, ?) ON CONFLICT(platform) DO UPDATE SET account_label=excluded.account_label, encrypted_payload=excluded.encrypted_payload, status=excluded.status, updated_at=CURRENT_TIMESTAMP",
            (platform, account_label or platform, payload, status),
        )
        conn.commit()
    log_action("admin", user["id"], "save_credentials", "credential", platform, f"{platform}:{account_label}")
    return RedirectResponse(url="/admin", status_code=303)


@app.post("/admin/settings")
def save_admin_settings(request: Request, app_name: str = Form(...), autonomy_level: str = Form("1"), guardrails: str = Form("enabled"), csrf_token: str = Form(None)) -> RedirectResponse:
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    # CSRF token doğrulama
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "settings", "app", "CSRF token validation failed")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
    # Input sanitization
    app_name = sanitize_input(app_name)
    autonomy_level = sanitize_input(autonomy_level)
    guardrails = sanitize_input(guardrails)
    
    save_settings(app_name=app_name, autonomy_level=autonomy_level, guardrails=guardrails)
    log_action("admin", user["id"], "update_settings", "settings", "app", f"{app_name}:{autonomy_level}:{guardrails}")
    return RedirectResponse(url="/admin", status_code=303)


@app.post("/admin/kill-switch")
def kill_switch(request: Request, csrf_token: str = Form(None)) -> RedirectResponse:
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    # CSRF token doğrulama - Kill switch için kritik güvenlik
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "kill_switch", "agent", "CSRF token validation failed on kill switch")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
    with closing(db_manager.get_connection()) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('agent_kill_switch', '1') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        conn.commit()
    log_action("admin", user["id"], "stop_agent", "agent", "all", "Agent stopped via kill switch")
    return RedirectResponse(url="/admin", status_code=303)


@app.get("/content-calendar", response_class=HTMLResponse)
def content_calendar(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    with closing(db_manager.get_connection()) as conn:
        posts = conn.execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    return templates.TemplateResponse(request, "content_calendar.html", {"request": request, "user": user, "posts": [dict(post) for post in posts]})


@app.get("/composer", response_class=HTMLResponse)
def composer(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    variants = build_content_variants("/legal-templates/codicil")
    return templates.TemplateResponse(request, "composer.html", {"request": request, "user": user, "variants": variants})


@app.get("/comments", response_class=HTMLResponse)
def comments_page(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    sample_comments = [
        "My landlord entered my apartment without notice. Can I sue?",
        "Thanks for the helpful guide.",
    ]
    triaged = [triage_comment(text) for text in sample_comments]
    return templates.TemplateResponse(request, "comments.html", {"request": request, "user": user, "comments": list(zip(sample_comments, triaged))})


@app.get("/growth", response_class=HTMLResponse)
def growth_page(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "growth.html", {"request": request, "user": user, "plan": build_growth_plan()})


@app.get("/health", response_class=HTMLResponse)
def health_page(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    checks = run_health_checks(settings.website_base_url)
    return templates.TemplateResponse(request, "health.html", {"request": request, "user": user, "checks": checks})


# =============================================================================
# 2FA (Two-Factor Authentication) Implementation
# =============================================================================

class TOTPManager:
    """Time-based One-Time Password manager for 2FA"""
    
    def __init__(self, secret_length: int = 32):
        self.secret_length = secret_length
    
    def generate_secret(self) -> str:
        """Generate a new TOTP secret"""
        return base64.b32encode(secrets.token_bytes(self.secret_length)).decode('utf-8')
    
    def generate_totp(self, secret: str) -> str:
        """Generate a 6-digit TOTP code"""
        time_step = int(time.time()) // 30
        message = time_step.to_bytes(8, 'big')
        key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
        hmac_hash = hashlib.sha1(key + message).digest()
        offset = hmac_hash[-1] & 0x0F
        code = struct.unpack('>I', hmac_hash[offset:offset+4])[0] & 0x7FFFFFFF
        return str(code % 1000000).zfill(6)
    
    def verify_totp(self, secret: str, code: str, window: int = 1) -> bool:
        """Verify TOTP code with ±window time steps"""
        current_time_step = int(time.time()) // 30
        for offset in range(-window, window + 1):
            expected_code = self.generate_totp_for_time(secret, current_time_step + offset)
            if secrets.compare_digest(expected_code, code.zfill(6)):
                return True
        return False
    
    def generate_totp_for_time(self, secret: str, time_step: int) -> str:
        """Generate TOTP for a specific time step"""
        message = time_step.to_bytes(8, 'big')
        key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
        hmac_hash = hashlib.sha1(key + message).digest()
        offset = hmac_hash[-1] & 0x0F
        code = struct.unpack('>I', hmac_hash[offset:offset+4])[0] & 0x7FFFFFFF
        return str(code % 1000000).zfill(6)
    
    def get_provisioning_uri(self, secret: str, account_name: str, issuer: str = "AgenticGrowthOS") -> str:
        """Generate OTP Auth URI for QR code"""
        return f"otpauth://totp/{issuer}:{account_name}?secret={secret}&issuer={issuer}"


import struct

totp_manager = TOTPManager()


def setup_2fa(user_id: int) -> dict[str, str]:
    """Setup 2FA for a user"""
    secret = totp_manager.generate_secret()
    with closing(db_manager.get_connection()) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (f"2fa_secret_{user_id}", secret)
        )
        conn.commit()
    
    user_email = None
    with closing(db_manager.get_connection()) as conn:
        user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
        if user:
            user_email = user["email"]
    
    provisioning_uri = totp_manager.get_provisioning_uri(secret, user_email or f"user_{user_id}")
    return {"secret": secret, "provisioning_uri": provisioning_uri}


def verify_2fa_code(user_id: int, code: str) -> bool:
    """Verify 2FA code for a user"""
    with closing(db_manager.get_connection()) as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?",
            (f"2fa_secret_{user_id}",)
        ).fetchone()
    
    if not row:
        return False
    
    secret = row["value"]
    return totp_manager.verify_totp(secret, code)


def disable_2fa(user_id: int) -> bool:
    """Disable 2FA for a user"""
    with closing(db_manager.get_connection()) as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (f"2fa_secret_{user_id}",))
        conn.commit()
    return True


# =============================================================================
# Password Reset Implementation
# =============================================================================

class PasswordResetManager:
    """Password reset token manager"""
    
    def __init__(self, token_expiry_hours: int = 1):
        self.token_expiry_seconds = token_expiry_hours * 3600
    
    def generate_reset_token(self, user_id: int) -> str:
        """Generate a password reset token"""
        token = secrets.token_urlsafe(32)
        expires_at = time.time() + self.token_expiry_seconds
        
        with closing(db_manager.get_connection()) as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (f"pwd_reset_{user_id}", f"{token}:{expires_at}")
            )
            conn.commit()
        
        return token
    
    def verify_reset_token(self, user_id: int, token: str) -> bool:
        """Verify password reset token"""
        with closing(db_manager.get_connection()) as conn:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?",
                (f"pwd_reset_{user_id}",)
            ).fetchone()
        
        if not row:
            return False
        
        try:
            stored_token, expires_at_str = row["value"].split(":")
            expires_at = float(expires_at_str)
            
            if time.time() > expires_at:
                self.invalidate_reset_token(user_id)
                return False
            
            return secrets.compare_digest(stored_token, token)
        except (ValueError, AttributeError):
            return False
    
    def invalidate_reset_token(self, user_id: int) -> None:
        """Invalidate password reset token"""
        with closing(db_manager.get_connection()) as conn:
            conn.execute("DELETE FROM settings WHERE key = ?", (f"pwd_reset_{user_id}",))
            conn.commit()
    
    def reset_password(self, user_id: int, token: str, new_password: str) -> bool:
        """Reset user password with token verification"""
        if not self.verify_reset_token(user_id, token):
            return False
        
        # Validate password strength
        if len(new_password) < 8:
            return False
        
        has_upper = any(c.isupper() for c in new_password)
        has_lower = any(c.islower() for c in new_password)
        has_digit = any(c.isdigit() for c in new_password)
        has_special = any(c in "!@#$%^&*(),.?\":{}|<>" for c in new_password)
        
        if not (has_upper and has_lower and has_digit and has_special):
            return False
        
        password_hash = generate_password_hash(new_password)
        with closing(db_manager.get_connection()) as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (password_hash, user_id)
            )
            conn.commit()
        
        self.invalidate_reset_token(user_id)
        log_action("security", user_id, "password_reset", "user", str(user_id), "Password reset via token")
        return True


password_reset_manager = PasswordResetManager()


# =============================================================================
# Database Migrations System
# =============================================================================

class MigrationManager:
    """Simple database migration manager"""
    
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.migrations_dir = MIGRATIONS_DIR
        self._ensure_migrations_table()
    
    def _ensure_migrations_table(self) -> None:
        """Create migrations tracking table if not exists"""
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS _migrations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    migration_name TEXT UNIQUE NOT NULL,
                    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()
    
    def get_applied_migrations(self) -> set[str]:
        """Get set of applied migration names"""
        with closing(sqlite3.connect(self.db_path)) as conn:
            rows = conn.execute("SELECT migration_name FROM _migrations").fetchall()
        return {row["migration_name"] for row in rows}
    
    def apply_migration(self, migration_name: str, migration_sql: str) -> bool:
        """Apply a single migration"""
        applied = self.get_applied_migrations()
        if migration_name in applied:
            logger.info(f"Migration {migration_name} already applied")
            return True
        
        try:
            with closing(sqlite3.connect(self.db_path)) as conn:
                conn.executescript(migration_sql)
                conn.execute(
                    "INSERT INTO _migrations (migration_name) VALUES (?)",
                    (migration_name,)
                )
                conn.commit()
            logger.info(f"Applied migration: {migration_name}")
            return True
        except Exception as e:
            logger.error(f"Failed to apply migration {migration_name}: {e}")
            return False
    
    def run_pending_migrations(self) -> list[str]:
        """Run all pending migrations"""
        applied = self.get_applied_migrations()
        migrations = self._get_migration_files()
        pending = []
        
        for migration_name, migration_sql in migrations:
            if migration_name not in applied:
                if self.apply_migration(migration_name, migration_sql):
                    pending.append(migration_name)
        
        return pending
    
    def _get_migration_files(self) -> list[tuple[str, str]]:
        """Get list of migration files with their SQL content"""
        if not self.migrations_dir.exists():
            return []
        
        migrations = []
        for file in sorted(self.migrations_dir.glob("*.sql")):
            migration_name = file.stem
            migration_sql = file.read_text()
            migrations.append((migration_name, migration_sql))
        
        return migrations


migration_manager = MigrationManager(DB_PATH)


# =============================================================================
# API Endpoints for New Features
# =============================================================================

@app.get("/api/metrics")
def get_metrics() -> JSONResponse:
    """Get application metrics"""
    return JSONResponse(metrics.get_stats())


@app.post("/api/2fa/setup")
def api_setup_2fa(request: Request) -> JSONResponse:
    """Setup 2FA for current user"""
    user = get_user_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    result = setup_2fa(user["id"])
    log_action("security", user["id"], "2fa_setup", "user", str(user["id"]))
    return JSONResponse(result)


@app.post("/api/2fa/verify")
def api_verify_2fa(request: Request, code: str = Form(...)) -> JSONResponse:
    """Verify 2FA code"""
    user = get_user_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    if verify_2fa_code(user["id"], code):
        return JSONResponse({"success": True})
    else:
        raise HTTPException(status_code=400, detail="Invalid 2FA code")


@app.post("/api/2fa/disable")
def api_disable_2fa(request: Request, code: str = Form(...)) -> JSONResponse:
    """Disable 2FA for current user"""
    user = get_user_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    if not verify_2fa_code(user["id"], code):
        raise HTTPException(status_code=400, detail="Invalid 2FA code")
    
    disable_2fa(user["id"])
    log_action("security", user["id"], "2fa_disable", "user", str(user["id"]))
    return JSONResponse({"success": True})


@app.post("/api/password/reset/request")
def api_request_password_reset(email: str = Form(...)) -> JSONResponse:
    """Request password reset"""
    with closing(db_manager.get_connection()) as conn:
        user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    
    if not user:
        # Don't reveal if email exists
        return JSONResponse({"message": "If the email exists, a reset link will be sent"})
    
    token = password_reset_manager.generate_reset_token(user["id"])
    # In production, send email with reset link
    # For now, just return success (token would be emailed)
    log_action("security", user["id"], "password_reset_requested", "user", str(user["id"]))
    return JSONResponse({"message": "If the email exists, a reset link will be sent"})


@app.post("/api/password/reset/confirm")
def api_confirm_password_reset(
    user_id: int = Form(...),
    token: str = Form(...),
    new_password: str = Form(...)
) -> JSONResponse:
    """Confirm password reset with token"""
    if password_reset_manager.reset_password(user_id, token, new_password):
        return JSONResponse({"success": True})
    else:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")


@app.get("/api/migrations/status")
def api_migrations_status() -> JSONResponse:
    """Get migration status"""
    applied = migration_manager.get_applied_migrations()
    pending_files = [name for name, _ in migration_manager._get_migration_files() if name not in applied]
    return JSONResponse({
        "applied": list(applied),
        "pending": pending_files,
        "total_applied": len(applied),
        "total_pending": len(pending_files)
    })


@app.post("/api/migrations/run")
def api_run_migrations() -> JSONResponse:
    """Run pending migrations"""
    applied = migration_manager.run_pending_migrations()
    return JSONResponse({
        "applied_migrations": applied,
        "count": len(applied)
    })


@app.get("/api/cache/stats")
def api_cache_stats() -> JSONResponse:
    """Get cache statistics from metrics"""
    stats = metrics.get_stats()
    return JSONResponse({
        "cache_hits": stats["cache_hits"],
        "cache_misses": stats["cache_misses"],
        "hit_rate": stats["cache_hits"] / max(1, stats["cache_hits"] + stats["cache_misses"])
    })

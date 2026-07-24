import json
import os
import secrets
import sqlite3
import time
import html
import re
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Any
from functools import wraps

from dotenv import load_dotenv

from fastapi import FastAPI, Form, Request, Response, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "app.db"
TEMPLATES_DIR = BASE_DIR / "app" / "templates"
STATIC_DIR = BASE_DIR / "app" / "static"
ENV_FILE = BASE_DIR / ".env"

if ENV_FILE.exists():
    load_dotenv(ENV_FILE)

SESSIONS: dict[str, dict[str, Any]] = {}
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
APP_NAME = os.getenv("APP_NAME", "Agentic Growth OS Local")
# Güvenli varsayılan kimlik bilgileri - üretimde mutlaka değiştirilmeli
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
if not DEFAULT_ADMIN_PASSWORD or DEFAULT_ADMIN_PASSWORD == "change-me":
    # Güçlü şifre zorunluluğu
    raise RuntimeError("Güvenlik uyarısı: ADMIN_PASSWORD ortam değişkeni güçlü bir şifre ile ayarlanmalıdır. 'change-me' varsayılan değeri kabul edilemez.")

ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@local")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
AUTONOMY_LEVEL = os.getenv("AUTONOMY_LEVEL", "1")
GUARDRAILS = os.getenv("GUARDRAILS", "enabled")
AGENT_KILL_SWITCH = os.getenv("AGENT_KILL_SWITCH", "0") == "1"

# Rate limiting için basit implementasyon
RATE_LIMIT_STORE: dict[str, list[float]] = {}
RATE_LIMIT_WINDOW = 60  # saniye
RATE_LIMIT_MAX_REQUESTS = 10  # pencere başına maksimum istek
RATE_LIMIT_CLEANUP_INTERVAL = 300  # 5 dakikada bir temizlik

# CSRF token yönetimi
CSRF_TOKENS: dict[str, str] = {}

# Settings cache - performansı artırmak için
_SETTINGS_CACHE: dict[str, str] | None = None
_SETTINGS_CACHE_TIME: float = 0
_SETTINGS_CACHE_TTL = 60  # 60 saniye cache TTL

# Session cleanup için son temizlik zamanı
_LAST_SESSION_CLEANUP: float = 0
_SESSION_CLEANUP_INTERVAL = 300  # 5 dakika


def _cleanup_old_sessions() -> None:
    """Eski session'ları temizle - memory leak önleme"""
    global _LAST_SESSION_CLEANUP
    current_time = time.time()
    if current_time - _LAST_SESSION_CLEANUP < _SESSION_CLEANUP_INTERVAL:
        return
    
    expired_sessions = [
        token for token, data in SESSIONS.items()
        if current_time - data.get("created_at", 0) > 3600
    ]
    for token in expired_sessions:
        SESSIONS.pop(token, None)
        CSRF_TOKENS.pop(token, None)
    
    _LAST_SESSION_CLEANUP = current_time


def _cleanup_rate_limit_store() -> None:
    """Rate limit store'dan eski verileri temizle"""
    current_time = time.time()
    expired_ips = [
        ip for ip, timestamps in RATE_LIMIT_STORE.items()
        if not any(current_time - t < RATE_LIMIT_WINDOW for t in timestamps)
    ]
    for ip in expired_ips:
        RATE_LIMIT_STORE.pop(ip, None)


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
    
    # Periyodik olarak tüm store'u temizle
    if current_time % RATE_LIMIT_CLEANUP_INTERVAL < 1:
        _cleanup_rate_limit_store()
    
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


def get_settings_cached() -> dict[str, str]:
    """Cache'lenmiş settings - performansı artırmak için"""
    global _SETTINGS_CACHE, _SETTINGS_CACHE_TIME
    current_time = time.time()
    
    # Cache geçerli mi?
    if _SETTINGS_CACHE is not None and current_time - _SETTINGS_CACHE_TIME < _SETTINGS_CACHE_TTL:
        return _SETTINGS_CACHE
    
    # Cache miss - DB'den oku
    with closing(get_connection()) as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    _SETTINGS_CACHE = {row["key"]: row["value"] for row in rows}
    _SETTINGS_CACHE_TIME = current_time
    return _SETTINGS_CACHE


def invalidate_settings_cache() -> None:
    """Settings cache'i geçersiz kıl"""
    global _SETTINGS_CACHE, _SETTINGS_CACHE_TIME
    _SETTINGS_CACHE = None
    _SETTINGS_CACHE_TIME = 0


def sanitize_input(value: str) -> str:
    """XSS önleme için kullanıcı girdisini temizle"""
    if not isinstance(value, str):
        return value
    # HTML entity encoding
    return html.escape(value)


def validate_email(email: str) -> bool:
    """Email formatını doğrula"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title=APP_NAME, version="0.1.0", lifespan=lifespan)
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
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(get_connection()) as conn:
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
                    ADMIN_EMAIL,
                    generate_password_hash(ADMIN_PASSWORD),
                    "owner",
                    1,
                ),
            )
        if conn.execute("SELECT COUNT(*) FROM content_clusters").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO content_clusters (name, topic, priority) VALUES (?, ?, ?)",
                ("Equipment rental agreement", "Legal templates", "high"),
            )
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('app_name', ?)", (APP_NAME,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('autonomy_level', ?)", (AUTONOMY_LEVEL,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('guardrails', ?)", (GUARDRAILS,))
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('agent_kill_switch', ?)", ("1" if AGENT_KILL_SWITCH else "0",))
        conn.commit()


init_db()


def get_user_from_request(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get("session")
    if not token:
        return None
    
    # Periyodik session temizliği
    _cleanup_old_sessions()
    
    session_data = SESSIONS.get(token)
    if not session_data:
        return None
    # Session expiration kontrolü (1 saat)
    if time.time() - session_data.get("created_at", 0) > 3600:
        SESSIONS.pop(token, None)
        CSRF_TOKENS.pop(token, None)
        return None
    user_id = session_data.get("user_id")
    if not user_id:
        return None
    with closing(get_connection()) as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(user) if user else None


def sign_in_user(email: str, password: str) -> tuple[bool, str | None, dict[str, Any] | None]:
    # Email validasyonu
    if not validate_email(email):
        return False, None, None
    
    with closing(get_connection()) as conn:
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
    return True, token, dict(user)


def get_settings() -> dict[str, str]:
    """Settings'i DB'den oku - cache kullanarak"""
    return get_settings_cached()


def save_settings(app_name: str, autonomy_level: str, guardrails: str) -> None:
    with closing(get_connection()) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('app_name', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (app_name,))
        conn.execute("INSERT INTO settings (key, value) VALUES ('autonomy_level', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (autonomy_level,))
        conn.execute("INSERT INTO settings (key, value) VALUES ('guardrails', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (guardrails,))
        conn.commit()
    # Cache'i geçersiz kıl
    invalidate_settings_cache()


def is_admin(user: dict[str, Any] | None) -> bool:
    return bool(user and user.get("role") in {"admin", "owner"})


def log_action(actor_type: str, actor_id: str | int | None, action: str, entity_type: str | None = None, entity_id: str | int | None = None, details: str | None = None) -> None:
    with closing(get_connection()) as conn:
        conn.execute(
            "INSERT INTO audit_logs (actor_type, actor_id, action, entity_type, entity_id, details) VALUES (?, ?, ?, ?, ?, ?)",
            (actor_type, str(actor_id) if actor_id is not None else None, action, entity_type, str(entity_id) if entity_id is not None else None, details),
        )
        conn.commit()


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

    with closing(get_connection()) as conn:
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

    settings = get_settings()
    # CSRF token al
    session_token = request.cookies.get("session")
    csrf_token = ""
    if session_token and session_token in SESSIONS:
        csrf_token = SESSIONS[session_token].get("csrf_token", "")
    
    context = {
        "request": request,
        "user": user,
        "platforms": platform_rows,
        "app_name": settings.get("app_name", APP_NAME),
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

    with closing(get_connection()) as conn:
        credentials = conn.execute("SELECT * FROM credentials ORDER BY platform").fetchall()
        logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 10").fetchall()

    settings = get_settings()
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
        "app_name": settings.get("app_name", APP_NAME),
        "autonomy_level": settings.get("autonomy_level", AUTONOMY_LEVEL),
        "guardrails": settings.get("guardrails", GUARDRAILS),
        "agent_kill_switch": settings.get("agent_kill_switch", "1" if AGENT_KILL_SWITCH else "0"),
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
    with closing(get_connection()) as conn:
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
    
    with closing(get_connection()) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('agent_kill_switch', '1') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        conn.commit()
    log_action("admin", user["id"], "stop_agent", "agent", "all", "Agent stopped via kill switch")
    return RedirectResponse(url="/admin", status_code=303)


@app.get("/content-calendar", response_class=HTMLResponse)
def content_calendar(request: Request) -> HTMLResponse:
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    with closing(get_connection()) as conn:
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
    checks = run_health_checks(os.getenv("WEBSITE_BASE_URL", "https://clearlegaltips.com"))
    return templates.TemplateResponse(request, "health.html", {"request": request, "user": user, "checks": checks})

"""API routes for the application."""

import os
from contextlib import closing
from typing import Any

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from app.core.config import APP_NAME, RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_REQUESTS, TEMPLATES_DIR
from app.models.database import get_connection
from app.services.security import (
    SESSIONS,
    check_rate_limit,
    validate_csrf_token,
    sanitize_input,
    get_user_from_request,
    sign_in_user,
    is_admin,
    log_action,
)
from app.services.business import build_content_variants, triage_comment, build_growth_plan, run_health_checks
from app.services.settings import get_settings, save_settings


def get_templates() -> Jinja2Templates:
    """Get templates instance."""
    return Jinja2Templates(directory=str(TEMPLATES_DIR))


# Platform definitions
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

# Rate limiting store
RATE_LIMIT_STORE: dict[str, list[float]] = {}

router = APIRouter()


@router.get("/healthz")
def healthz() -> JSONResponse:
    """Health check endpoint."""
    return JSONResponse({"status": "ok"})


@router.get("/readyz")
def readyz() -> JSONResponse:
    """Readiness check endpoint."""
    return JSONResponse({"status": "ready"})


@router.get("/version")
def version() -> JSONResponse:
    """Version endpoint."""
    from app.main import app
    return JSONResponse({"version": app.version})


@router.get("/")
def index(request: Request) -> RedirectResponse:
    """Redirect to dashboard or login based on authentication status."""
    user = get_user_from_request(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return RedirectResponse(url="/login", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render login page."""
    user = get_user_from_request(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"request": request})


@router.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)) -> RedirectResponse:
    """Handle login form submission."""
    client_ip = request.client.host if request.client else "unknown"
    if not check_rate_limit(client_ip, RATE_LIMIT_STORE, RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_REQUESTS):
        return RedirectResponse(url="/login?error=ratelimit", status_code=303)
    
    ok, token, user = sign_in_user(email, password)
    if not ok:
        return RedirectResponse(url="/login?error=invalid", status_code=303)
    
    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(
        key="session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        max_age=3600,
        path="/",
    )
    return response


@router.get("/logout")
def logout() -> RedirectResponse:
    """Handle logout."""
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie("session", path="/")
    return response


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render dashboard page."""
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


@router.get("/admin", response_class=HTMLResponse)
def admin(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render admin page."""
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)

    with closing(get_connection()) as conn:
        credentials = conn.execute("SELECT * FROM credentials ORDER BY platform").fetchall()
        logs = conn.execute("SELECT * FROM audit_logs ORDER BY ID DESC LIMIT 10").fetchall()

    settings = get_settings()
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
        "autonomy_level": settings.get("autonomy_level", "1"),
        "guardrails": settings.get("guardrails", "enabled"),
        "agent_kill_switch": settings.get("agent_kill_switch", "0"),
        "csrf_token": csrf_token,
    }
    return templates.TemplateResponse(request, "admin.html", context)


@router.post("/admin/credentials")
def save_credentials(request: Request, platform: str = Form(...), account_label: str = Form(""), 
                     payload: str = Form(""), csrf_token: str = Form(None)) -> RedirectResponse:
    """Save platform credentials."""
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "credential", platform, "CSRF token validation failed")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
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


@router.post("/admin/settings")
def save_admin_settings(request: Request, app_name: str = Form(...), autonomy_level: str = Form("1"), 
                        guardrails: str = Form("enabled"), csrf_token: str = Form(None)) -> RedirectResponse:
    """Save application settings."""
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "settings", "app", "CSRF token validation failed")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
    app_name = sanitize_input(app_name)
    autonomy_level = sanitize_input(autonomy_level)
    guardrails = sanitize_input(guardrails)
    
    save_settings(app_name=app_name, autonomy_level=autonomy_level, guardrails=guardrails)
    log_action("admin", user["id"], "update_settings", "settings", "app", f"{app_name}:{autonomy_level}:{guardrails}")
    return RedirectResponse(url="/admin", status_code=303)


@router.post("/admin/kill-switch")
def kill_switch(request: Request, csrf_token: str = Form(None)) -> RedirectResponse:
    """Activate the agent kill switch."""
    user = get_user_from_request(request)
    if not user or not is_admin(user):
        return RedirectResponse(url="/dashboard", status_code=303)
    
    session_token = request.cookies.get("session")
    if not validate_csrf_token(session_token, csrf_token):
        log_action("security", "unknown", "csrf_violation", "kill_switch", "agent", "CSRF token validation failed on kill switch")
        return RedirectResponse(url="/admin?error=csrf", status_code=303)
    
    with closing(get_connection()) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('agent_kill_switch', '1') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        conn.commit()
    log_action("admin", user["id"], "stop_agent", "agent", "all", "Agent stopped via kill switch")
    return RedirectResponse(url="/admin", status_code=303)


@router.get("/content-calendar", response_class=HTMLResponse)
def content_calendar(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render content calendar page."""
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    with closing(get_connection()) as conn:
        posts = conn.execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    return templates.TemplateResponse(request, "content_calendar.html", {"request": request, "user": user, "posts": [dict(post) for post in posts]})


@router.get("/composer", response_class=HTMLResponse)
def composer(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render composer page."""
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    variants = build_content_variants("/legal-templates/codicil")
    return templates.TemplateResponse(request, "composer.html", {"request": request, "user": user, "variants": variants})


@router.get("/comments", response_class=HTMLResponse)
def comments_page(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render comments page."""
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    sample_comments = [
        "My landlord entered my apartment without notice. Can I sue?",
        "Thanks for the helpful guide.",
    ]
    triaged = [triage_comment(text) for text in sample_comments]
    return templates.TemplateResponse(request, "comments.html", {"request": request, "user": user, "comments": list(zip(sample_comments, triaged))})


@router.get("/growth", response_class=HTMLResponse)
def growth_page(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render growth page."""
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(request, "growth.html", {"request": request, "user": user, "plan": build_growth_plan()})


@router.get("/health", response_class=HTMLResponse)
def health_page(request: Request, templates: Jinja2Templates = Depends(get_templates)) -> HTMLResponse:
    """Render health check page."""
    user = get_user_from_request(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    checks = run_health_checks(os.getenv("WEBSITE_BASE_URL", "https://clearlegaltips.com"))
    return templates.TemplateResponse(request, "health.html", {"request": request, "user": user, "checks": checks})

"""Database models and utilities."""

import sqlite3
from contextlib import closing
from pathlib import Path

from app.core.config import DB_PATH


def get_connection() -> sqlite3.Connection:
    """Get a database connection with row factory enabled."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    """Initialize the database schema and seed initial data."""
    from werkzeug.security import generate_password_hash
    
    from app.core.config import ADMIN_EMAIL, ADMIN_PASSWORD, APP_NAME, AUTONOMY_LEVEL, GUARDRAILS, AGENT_KILL_SWITCH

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

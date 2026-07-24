"""Settings management service."""

from typing import Any

from app.models.database import get_connection


def get_settings() -> dict[str, str]:
    """Get all settings from the database."""
    with get_connection() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def save_settings(app_name: str, autonomy_level: str, guardrails: str) -> None:
    """Save application settings to the database."""
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('app_name', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", 
            (app_name,)
        )
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('autonomy_level', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", 
            (autonomy_level,)
        )
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('guardrails', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", 
            (guardrails,)
        )
        conn.commit()

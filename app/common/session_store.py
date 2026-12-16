"""Server-side session storage shared by both apps.

Lookups are parameterised here on purpose: session handling is not one of the
five attacks being studied, so it should not add extra flaws. What differs
between the apps is the cookie flags (A07) set when the cookie is issued.
"""
import secrets
from datetime import datetime, timedelta, timezone

from app.common.db import get_connection

SESSION_HOURS = 2


def create_session(user_id: int) -> str:
    sid = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)",
            (sid, user_id, expires),
        )
    return sid


def get_user_by_session(sid):
    if not sid:
        return None
    with get_connection() as conn:
        return conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.id = ? AND s.expires_at > datetime('now')",
            (sid,),
        ).fetchone()


def delete_session(sid) -> None:
    if sid:
        with get_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))

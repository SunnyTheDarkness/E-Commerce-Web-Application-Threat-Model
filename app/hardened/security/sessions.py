"""Session cookie hardening (A07, the contributing weakness of T02).

HttpOnly:  injected script cannot read the cookie (limits XSS token theft).
SameSite:  Strict - the browser will not send it on cross-site requests.
Secure:    set COOKIE_SECURE=1 when served over HTTPS.

The cookie is named sid_h, not sid, so running the vulnerable app (sid) and
the hardened app side by side on 127.0.0.1 never overwrites each other's login.
"""
import os

from app.common.session_store import SESSION_HOURS

COOKIE_NAME = "sid_h"
SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"


def issue_cookie(response, sid: str) -> None:
    response.set_cookie(
        COOKIE_NAME,
        sid,
        httponly=True,
        samesite="Strict",
        secure=SECURE,
        max_age=SESSION_HOURS * 3600,
        path="/",
    )


def clear_cookie(response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")

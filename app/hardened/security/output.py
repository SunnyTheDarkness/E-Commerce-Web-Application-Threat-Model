"""C02: output encoding and Content-Security-Policy.

Layer 2: Jinja auto-escaping is on for every template and the hardened routes
never mark stored text as safe. Layer 3: even if a script were injected, CSP
stops injected content from running and blocks framing, plugins and base-tag tricks.
"""
from flask import g, request

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def ensure_autoescape(app) -> None:
    """Fail at start-up if template auto-escaping was ever switched off."""
    if not app.jinja_env.autoescape("page.html"):
        raise RuntimeError("Jinja auto-escaping must stay enabled")


def apply_security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if response.mimetype == "text/html" and g.get("user") is not None:
        response.headers["Cache-Control"] = "no-store"
    if request.endpoint == "static":
        response.cache_control.public = True
        response.cache_control.max_age = 3600
    return response

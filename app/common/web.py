"""Shared Flask setup for the vulnerable and hardened storefronts."""
from pathlib import Path

from flask import g, request

from app.common.session_store import get_user_by_session

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "app" / "common" / "templates"
STATIC = ROOT / "app" / "common" / "static"


def money(value) -> str:
    """Format a numeric price as a US dollar amount with two decimal places."""
    return f"${float(value):,.2f}"


def configure_common_app(
    app,
    *,
    cookie_name: str,
    build_label: str,
    build_class: str,
    blueprints,
    csrf_token_provider=None,
) -> None:
    """Register shared user loading, template values, filters and route groups."""
    @app.before_request
    def load_user():
        g.user = get_user_by_session(request.cookies.get(cookie_name))

    @app.context_processor
    def inject_globals():
        return {
            "user": g.get("user"),
            "build_label": build_label,
            "build_class": build_class,
            "csrf_token": csrf_token_provider() if csrf_token_provider else None,
        }

    app.jinja_env.filters["money"] = money
    for module in blueprints:
        app.register_blueprint(module.bp)

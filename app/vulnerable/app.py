"""Intentionally VULNERABLE e-commerce app (port 5001). Security demo only.

Run from the repo root:  python -m app.vulnerable.app
"""
from pathlib import Path

from flask import Flask, g, request

from app.common.session_store import get_user_by_session
from app.vulnerable.routes import account, auth, invoice, orders, reviews, search

TEMPLATES = Path(__file__).resolve().parents[1] / "common" / "templates"
BANNER = "INTENTIONALLY VULNERABLE BUILD - security demo only. Never expose to a network."


def create_app() -> Flask:
    app = Flask(__name__, template_folder=str(TEMPLATES))

    @app.before_request
    def load_user():
        g.user = get_user_by_session(request.cookies.get("sid"))

    @app.context_processor
    def inject_globals():
        return {"user": g.get("user"), "banner": BANNER}

    for module in (auth, search, reviews, orders, account, invoice):
        app.register_blueprint(module.bp)
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)

"""Intentionally VULNERABLE e-commerce app (port 5001). Security demo only.

Run from the repo root:  python -m app.vulnerable.app
"""
from flask import Flask

from app.common.web import STATIC, TEMPLATES, configure_common_app
from app.vulnerable.routes import account, auth, invoice, orders, reviews, search

BLUEPRINTS = (auth, search, reviews, orders, account, invoice)


def create_app() -> Flask:
    app = Flask(
        __name__, template_folder=str(TEMPLATES), static_folder=str(STATIC), static_url_path="/static"
    )
    configure_common_app(
        app,
        cookie_name="sid",
        build_label="VULNERABLE BUILD",
        build_class="vulnerable",
        blueprints=BLUEPRINTS,
    )
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5001, debug=False)

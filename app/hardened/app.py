"""HARDENED e-commerce app (port 5002): same URLs as the vulnerable app.

Run from the repo root:  python -m app.hardened.app
"""
import os
import secrets
from pathlib import Path

from flask import Flask, Response, abort, g, request

from app.common.session_store import get_user_by_session
from app.hardened.routes import account, auth, invoice, orders, reviews, search
from app.hardened.security import audit, csrf, output, sessions

TEMPLATES = Path(__file__).resolve().parents[1] / "common" / "templates"
BANNER = "HARDENED BUILD - defence in depth enabled (security demo)."
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def create_app() -> Flask:
    app = Flask(__name__, template_folder=str(TEMPLATES))
    app.config["CSRF_SECRET"] = (os.environ.get("APP_SECRET") or secrets.token_hex(32)).encode()
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # small request bodies only
    output.ensure_autoescape(app)

    @app.before_request
    def load_user_and_check_csrf():
        g.user = get_user_by_session(request.cookies.get(sessions.COOKIE_NAME))
        if request.method in STATE_CHANGING:
            if not csrf.same_origin(request):
                audit.log_event("csrf_blocked", reason="origin_mismatch",
                                origin=request.headers.get("Origin", ""))
                abort(403)
            if g.user is not None and not csrf.valid_token(
                app.config["CSRF_SECRET"],
                request.cookies.get(sessions.COOKIE_NAME),
                request.form.get("csrf_token"),
            ):
                audit.log_event("csrf_blocked", reason="missing_or_bad_token")
                abort(403)

    @app.context_processor
    def inject_globals():
        sid = request.cookies.get(sessions.COOKIE_NAME)
        token = (
            csrf.make_token(app.config["CSRF_SECRET"], sid)
            if g.get("user") is not None and sid
            else None
        )
        return {"user": g.get("user"), "banner": BANNER, "banner_class": "secure",
                "csrf_token": token}

    app.after_request(output.apply_security_headers)

    # Generic error pages: no stack traces, SQL errors or file paths leak out.
    messages = {400: "Invalid input.", 403: "Request blocked.", 404: "Not found.",
                405: "Method not allowed.", 413: "Request too large.",
                500: "Something went wrong."}

    def plain_error(error):
        code = getattr(error, "code", 500)
        return Response(messages.get(code, "Error."), status=code, mimetype="text/plain")

    for code in messages:
        app.register_error_handler(code, plain_error)

    for module in (auth, search, reviews, orders, account, invoice):
        app.register_blueprint(module.bp)
    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("APP_HOST", "127.0.0.1"), port=5002, debug=False)

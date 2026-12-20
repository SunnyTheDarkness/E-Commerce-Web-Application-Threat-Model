"""HARDENED e-commerce app (port 5002): same URLs as the vulnerable app.

Run from the repo root:  python -m app.hardened.app
"""
import os
import secrets

from flask import Flask, Response, abort, g, request

from app.common.web import STATIC, TEMPLATES, configure_common_app
from app.hardened.routes import account, auth, invoice, orders, reviews, search
from app.hardened.security import audit, csrf, output, sessions

BLUEPRINTS = (auth, search, reviews, orders, account, invoice)
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def create_app() -> Flask:
    app = Flask(
        __name__, template_folder=str(TEMPLATES), static_folder=str(STATIC), static_url_path="/static"
    )
    app.config["CSRF_SECRET"] = (os.environ.get("APP_SECRET") or secrets.token_hex(32)).encode()
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # small request bodies only
    output.ensure_autoescape(app)

    def csrf_token_provider():
        sid = request.cookies.get(sessions.COOKIE_NAME)
        return (
            csrf.make_token(app.config["CSRF_SECRET"], sid)
            if g.get("user") is not None and sid
            else None
        )

    configure_common_app(
        app,
        cookie_name=sessions.COOKIE_NAME,
        build_label="HARDENED BUILD",
        build_class="hardened",
        blueprints=BLUEPRINTS,
        csrf_token_provider=csrf_token_provider,
    )

    @app.before_request
    def check_csrf():
        if request.method in STATE_CHANGING:
            if request.endpoint == "auth.login" and not (
                request.headers.get("Origin") or request.headers.get("Referer")
            ):
                audit.log_event("csrf_blocked", reason="missing_origin")
                abort(403)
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

    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("APP_HOST", "127.0.0.1"), port=5002, debug=False)

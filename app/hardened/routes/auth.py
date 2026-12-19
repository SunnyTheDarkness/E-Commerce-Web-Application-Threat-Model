"""Login / logout. Controls: C06 + C01 + C07 (A02), session cookie flags (A07)."""
from flask import Blueprint, redirect, render_template, request, make_response
from werkzeug.security import check_password_hash, generate_password_hash

from app.common.session_store import create_session, delete_session
from app.hardened.security import audit, db_access, sanitize, sessions

bp = Blueprint("auth", __name__)

# Checked when the username does not exist, so response time does not reveal it.
DUMMY_HASH = generate_password_hash("not-a-real-password")


def _failed(username: str):
    audit.log_event("login_failed", username=username)
    return render_template("login.html", error="Invalid credentials"), 401


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    raw_username = request.form.get("username", "")
    try:  # layer 1 (C06): reject anything that is not a plain username
        username = sanitize.validate_username(raw_username)
        password = sanitize.validate_password(request.form.get("password", ""))
    except sanitize.ValidationError:
        audit.log_event("login_rejected_input", username=raw_username)
        return render_template("login.html", error="Invalid credentials"), 401

    user = db_access.find_user_for_login(username)  # layer 2/3 (C01 + C07)
    if not check_password_hash(user["password_hash"] if user else DUMMY_HASH, password) or user is None:
        return _failed(username)

    # New session id on every login (prevents session fixation).
    delete_session(request.cookies.get(sessions.COOKIE_NAME))
    sid = create_session(user["id"])
    audit.log_event("login_success", username=username)
    resp = make_response(redirect("/"))
    sessions.issue_cookie(resp, sid)
    return resp


@bp.route("/logout", methods=["POST"])
def logout():
    delete_session(request.cookies.get(sessions.COOKIE_NAME))
    resp = redirect("/")
    sessions.clear_cookie(resp)
    return resp

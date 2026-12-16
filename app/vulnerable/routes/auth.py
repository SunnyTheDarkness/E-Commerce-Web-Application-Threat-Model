"""Login / logout. Flaws: A02 (SQL injection, T01) and A07 (weak cookie flags)."""
import sqlite3

from flask import Blueprint, make_response, redirect, render_template, request
from werkzeug.security import check_password_hash

from app.common.db import get_connection
from app.common.session_store import create_session, delete_session

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = get_connection()
    conn.create_function("verify_pw", 2, check_password_hash)
    # VULNERABLE (A02 / T01): user input concatenated straight into the SQL string.
    sql = (
        "SELECT id, username FROM users "
        f"WHERE username = '{username}' AND verify_pw(password_hash, '{password}')"
    )
    try:
        row = conn.execute(sql).fetchone()
    except sqlite3.Error as exc:
        return f"Database error: {exc}", 500  # verbose error leaks the query structure

    if row is None:
        return render_template("login.html", error="Invalid credentials"), 401

    sid = create_session(row["id"])
    resp = make_response(redirect("/"))
    # VULNERABLE (A07): no HttpOnly, no SameSite, no Secure -> readable by injected JS.
    resp.set_cookie("sid", sid)
    return resp


@bp.route("/logout", methods=["POST"])
def logout():
    delete_session(request.cookies.get("sid"))
    resp = redirect("/")
    resp.delete_cookie("sid")
    return resp

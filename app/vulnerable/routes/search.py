"""Catalog search. Flaw: A01 (UNION-based SQL injection, T01)."""
import sqlite3

from flask import Blueprint, render_template, request

from app.common.db import get_connection

bp = Blueprint("search", __name__)


@bp.route("/")
@bp.route("/search")
def search():
    q = request.args.get("q", "")
    conn = get_connection()
    # VULNERABLE (A01 / T01): query string built by concatenation.
    sql = f"SELECT id, name, description, price FROM products WHERE name LIKE '%{q}%'"
    try:
        rows = conn.execute(sql).fetchall()
    except sqlite3.Error as exc:
        return f"Database error: {exc}", 500
    return render_template("search.html", q=q, products=rows)

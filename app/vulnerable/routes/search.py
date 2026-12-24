"""Catalog search. Flaw: A01 (UNION-based SQL injection, T01)."""
import sqlite3

from flask import Blueprint, render_template, request

from app.common.db import query_all

bp = Blueprint("search", __name__)


@bp.route("/")
@bp.route("/search")
def search():
    q = request.args.get("q", "")
    
    # VULNERABLE (A01 / T01): query string built by concatenation.
    sql = f"SELECT id, name, description, price FROM products WHERE name LIKE '%{q}%'"
    try:
        rows = query_all(sql)
    except sqlite3.Error:
        return "Search failed", 500
    return render_template("search.html", q=q, products=rows)

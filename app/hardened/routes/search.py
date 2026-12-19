"""Catalog search. Controls: C06 + C01 + C07 (A01)."""
from flask import Blueprint, abort, render_template, request

from app.hardened.security import audit, db_access, sanitize

bp = Blueprint("search", __name__)


@bp.route("/")
@bp.route("/search")
def search():
    try:
        q = sanitize.validate_search_query(request.args.get("q", ""))
    except sanitize.ValidationError:
        audit.log_event("search_rejected", reason="invalid_query")
        abort(400)
    if sanitize.looks_malicious(q):  # audit only; the query is safe either way
        audit.log_event("suspicious_search", query=q)
    return render_template("search.html", q=q, products=db_access.search_products(q))

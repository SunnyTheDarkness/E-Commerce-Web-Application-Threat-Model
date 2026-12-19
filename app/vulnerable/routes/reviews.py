"""Product page and reviews. Flaw: A04 (stored XSS, T02)."""
from contextlib import closing

from flask import Blueprint, abort, g, redirect, render_template, request
from markupsafe import Markup

from app.common.auth import login_required
from app.common.db import get_connection, query_all, query_one

bp = Blueprint("reviews", __name__)


@bp.route("/products/<int:product_id>")
def product(product_id: int):
    item = query_one("SELECT * FROM products WHERE id = ?", (product_id,))
    if item is None:
        abort(404)
    rows = query_all(
        "SELECT r.rating, r.body, r.created_at, u.username FROM reviews r "
        "JOIN users u ON u.id = r.user_id WHERE r.product_id = ? ORDER BY r.id",
        (product_id,),
    )
    # VULNERABLE (A04 / T02): Markup() tells Jinja the text is already safe HTML,
    # so stored review text is rendered unescaped.
    reviews = [{**dict(r), "body": Markup(r["body"])} for r in rows]
    return render_template("product.html", product=item, reviews=reviews)


@bp.route("/products/<int:product_id>/reviews", methods=["POST"])
@login_required
def add_review(product_id: int):
    rating = min(max(request.form.get("rating", default=5, type=int), 1), 5)
    body = request.form.get("body", "")  # VULNERABLE (A04): stored with no validation
    with closing(get_connection()) as conn:
        with conn:
            conn.execute(
                "INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
                (product_id, g.user["id"], rating, body),
            )
    return redirect(f"/products/{product_id}")

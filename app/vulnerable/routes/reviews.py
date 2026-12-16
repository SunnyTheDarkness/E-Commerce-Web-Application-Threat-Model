"""Product page and reviews. Flaw: A04 (stored XSS, T02)."""
from flask import Blueprint, abort, g, redirect, render_template, request
from markupsafe import Markup

from app.common.db import get_connection

bp = Blueprint("reviews", __name__)


@bp.route("/products/<int:product_id>")
def product(product_id: int):
    conn = get_connection()
    item = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if item is None:
        abort(404)
    rows = conn.execute(
        "SELECT r.rating, r.body, r.created_at, u.username FROM reviews r "
        "JOIN users u ON u.id = r.user_id WHERE r.product_id = ? ORDER BY r.id",
        (product_id,),
    ).fetchall()
    # VULNERABLE (A04 / T02): Markup() tells Jinja the text is already safe HTML,
    # so stored review text is rendered unescaped.
    reviews = [{**dict(r), "body": Markup(r["body"])} for r in rows]
    return render_template("product.html", product=item, reviews=reviews)


@bp.route("/products/<int:product_id>/reviews", methods=["POST"])
def add_review(product_id: int):
    if g.user is None:
        return redirect("/login")
    rating = min(max(request.form.get("rating", default=5, type=int), 1), 5)
    body = request.form.get("body", "")  # VULNERABLE (A04): stored with no validation
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
            (product_id, g.user["id"], rating, body),
        )
    return redirect(f"/products/{product_id}")

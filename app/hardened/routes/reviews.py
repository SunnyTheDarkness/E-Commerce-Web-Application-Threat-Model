"""Product page and reviews. Controls: C06 + C02 + CSP + HttpOnly cookie (A04)."""
from flask import Blueprint, abort, g, redirect, render_template, request

from app.hardened.security import audit, authz, db_access, sanitize

bp = Blueprint("reviews", __name__)


@bp.route("/products/<int:product_id>")
def product(product_id: int):
    item = db_access.get_product(product_id)
    if item is None:
        abort(404)
    # Plain strings only: Jinja escapes them (C02). Nothing is marked safe.
    return render_template("product.html", product=item, reviews=db_access.get_reviews(product_id))


@bp.route("/products/<int:product_id>/reviews", methods=["POST"])
@authz.login_required
def add_review(product_id: int):
    if db_access.get_product(product_id) is None:
        abort(404)
    raw_body = request.form.get("body", "")
    try:
        rating = sanitize.validate_rating(request.form.get("rating"))
        body = sanitize.sanitize_review(raw_body)  # C06: sanitise on write
    except sanitize.ValidationError:
        audit.log_event("review_rejected", product_id=product_id)
        abort(400)
    if body != raw_body.strip():
        audit.log_event("review_sanitised", product_id=product_id, original=raw_body)
    db_access.add_review(product_id, g.user["id"], rating, body)
    return redirect(f"/products/{product_id}")

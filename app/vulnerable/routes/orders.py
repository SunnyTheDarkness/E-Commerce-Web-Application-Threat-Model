"""Order history. Flaw: A05 (IDOR, T04) - sequential ids and no ownership check."""
from flask import Blueprint, abort, g, redirect, render_template

from app.common.db import get_connection

bp = Blueprint("orders", __name__)


@bp.route("/orders")
def my_orders():
    if g.user is None:
        return redirect("/login")
    rows = get_connection().execute(
        "SELECT id AS ref, total, status, created_at FROM orders WHERE user_id = ? ORDER BY id",
        (g.user["id"],),
    ).fetchall()
    return render_template("orders.html", orders=rows)


@bp.route("/orders/<int:order_id>")
def order_detail(order_id: int):
    if g.user is None:
        return redirect("/login")
    conn = get_connection()
    # VULNERABLE (A05 / T04): order looked up by guessable sequential id; the
    # logged-in user is never compared with the order's owner.
    order = conn.execute(
        "SELECT o.*, o.id AS ref, u.username, u.email, u.shipping_address "
        "FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?",
        (order_id,),
    ).fetchone()
    if order is None:
        abort(404)
    items = conn.execute(
        "SELECT p.name, i.quantity, i.unit_price FROM order_items i "
        "JOIN products p ON p.id = i.product_id WHERE i.order_id = ?",
        (order_id,),
    ).fetchall()
    return render_template(
        "order.html", order=order, items=items, invoice_file=f"invoice_{order['id']}.pdf"
    )

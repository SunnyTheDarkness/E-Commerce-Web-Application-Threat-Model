"""Order history. Control: C04 - UUID ids and ownership checks (A05)."""
from flask import abort, Blueprint, g, render_template

from app.hardened.security import authz, db_access

bp = Blueprint("orders", __name__)


@bp.route("/orders")
@authz.login_required
def my_orders():
    return render_template("orders.html", orders=db_access.list_orders(g.user["id"]))


@bp.route("/orders/<order_ref>")
@authz.login_required
def order_detail(order_ref: str):
    order = authz.get_authorized_order(order_ref)
    if order is None:
        abort(404)  # same answer for "missing" and "not yours"
    return render_template(
        "order.html",
        order=order,
        items=db_access.get_order_items(order["id"]),
        invoice_file=f"invoice_{order['id']}.pdf",
    )

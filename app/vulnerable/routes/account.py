"""Account update. Flaw: A03 (CSRF, T05) - no token, no Origin/Referer check."""
from flask import Blueprint, g, redirect, render_template, request

from app.common.db import get_connection

bp = Blueprint("account", __name__)


@bp.route("/account")
def view():
    if g.user is None:
        return redirect("/login")
    return render_template("account.html")


@bp.route("/account/update", methods=["POST"])
def update():
    if g.user is None:
        return redirect("/login")
    email = request.form.get("email", "")
    address = request.form.get("shipping_address", "")
    # VULNERABLE (A03 / T05): any site can make the victim's browser send this
    # POST; the session cookie is the only thing checked.
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET email = ?, shipping_address = ? WHERE id = ?",
            (email, address, g.user["id"]),
        )
    return redirect("/account")

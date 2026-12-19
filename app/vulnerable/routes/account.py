"""Account update. Flaw: A03 (CSRF, T05) - no token, no Origin/Referer check."""
from contextlib import closing

from flask import Blueprint, g, redirect, render_template, request

from app.common.auth import login_required
from app.common.db import get_connection

bp = Blueprint("account", __name__)


@bp.route("/account")
@login_required
def view():
    return render_template("account.html")


@bp.route("/account/update", methods=["POST"])
@login_required
def update():
    email = request.form.get("email", "")
    address = request.form.get("shipping_address", "")
    # VULNERABLE (A03 / T05): any site can make the victim's browser send this
    # POST; the session cookie is the only thing checked.
    with closing(get_connection()) as conn:
        with conn:
            conn.execute(
                "UPDATE users SET email = ?, shipping_address = ? WHERE id = ?",
                (email, address, g.user["id"]),
            )
    return redirect("/account")

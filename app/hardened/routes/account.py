"""Account update. Controls: C05 (token + Origin + SameSite) and C06 + C01 (T05)."""
from flask import Blueprint, abort, g, redirect, render_template, request

from app.hardened.security import audit, authz, db_access, sanitize

bp = Blueprint("account", __name__)


@bp.route("/account")
@authz.login_required
def view():
    return render_template("account.html")


@bp.route("/account/update", methods=["POST"])
@authz.login_required
def update():
    # The CSRF token and Origin were already verified in app.before_request.
    try:
        email = sanitize.validate_email(request.form.get("email", ""))
        address = sanitize.validate_address(request.form.get("shipping_address", ""))
    except sanitize.ValidationError:
        audit.log_event("account_update_rejected")
        abort(400)
    db_access.update_account(g.user["id"], email, address)
    audit.log_event("account_updated")
    return redirect("/account")

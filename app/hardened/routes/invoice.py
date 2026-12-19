"""Invoice download. Controls: C03 (allow-list, shell=False, sandbox) + C04 (A06)."""
from flask import Blueprint, abort, g, request, send_file

from app.hardened.security import audit, authz, db_access, files

bp = Blueprint("invoice", __name__)


@bp.route("/invoice/download")
@authz.login_required
def download():
    name = request.args.get("file", "")
    try:
        order_id, path = files.safe_invoice_path(name)
    except files.InvalidInvoice:
        audit.log_event("invoice_path_blocked", file=name)
        abort(404)
    if db_access.get_order_owner(order_id) != g.user["id"]:  # ownership (C04)
        audit.log_event("invoice_idor_blocked", file=name)
        abort(404)
    if not files.validate_with_tool(path):
        abort(404)
    return send_file(path, mimetype="application/pdf", download_name=name)

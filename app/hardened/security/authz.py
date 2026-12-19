"""C04: authorisation - login checks, unguessable ids and ownership checks."""
import uuid
from functools import wraps

from flask import g, redirect

from app.hardened.security import audit, db_access


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect("/login")
        return view(*args, **kwargs)

    return wrapped


def parse_order_ref(ref: str):
    """Orders are addressed by UUID (layer 1: ids cannot be guessed or counted)."""
    try:
        return str(uuid.UUID(ref))
    except ValueError:
        return None


def get_authorized_order(ref: str):
    """Return the order only if it belongs to the logged-in user, else None.

    Missing, malformed and foreign orders all give the same None, so the
    response never reveals whether someone else's order exists (layer 2).
    Foreign access attempts are written to the audit log (layer 3).
    """
    public_id = parse_order_ref(ref)
    if public_id is None:
        audit.log_event("idor_blocked", reason="not_a_uuid", ref=ref)
        return None
    order = db_access.get_order_by_public_id(public_id)
    if order is None:
        return None
    if order["user_id"] != g.user["id"]:
        audit.log_event("idor_blocked", reason="not_owner", ref=public_id)
        return None
    return order

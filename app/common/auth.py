"""Authentication helpers shared by the two teaching apps."""
from functools import wraps

from flask import g, redirect


def login_required(view):
    """Keep the demo's existing unauthenticated redirect behavior in one place."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect("/login")
        return view(*args, **kwargs)

    return wrapped

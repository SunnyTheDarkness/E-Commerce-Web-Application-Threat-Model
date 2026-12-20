"""Shared helpers for the hardened and regression tests."""
import re
from contextlib import closing

from app.common.db import get_connection

TOKEN = re.compile(r'name="csrf_token" value="([0-9a-f]+)"')


def login(client, username, password):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        headers={"Origin": "http://localhost"},
    )


def csrf_token(client, path="/account"):
    """Read the token the way a browser would: from the rendered form."""
    match = TOKEN.search(client.get(path).get_data(as_text=True))
    assert match, "no csrf_token field on " + path
    return match.group(1)


def order_ref(order_id):
    with closing(get_connection()) as conn:
        return conn.execute("SELECT public_id FROM orders WHERE id = ?", (order_id,)).fetchone()[0]

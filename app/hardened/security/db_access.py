"""C01 parameterised queries + C07 least-privilege database access.

Every SQL statement in the hardened app lives here and uses `?` placeholders,
so user input is only ever DATA, never SQL text (C01).

C07: reads use a connection opened in SQLite read-only mode, so even a
successful injection could not modify data. Only the two write functions
below (add_review, update_account) open a writable connection. SQLite has no
database users or roles, so read-only mode is the closest equivalent; with
PostgreSQL or MySQL this becomes separate database accounts with GRANTs.
"""
from contextlib import closing

from app.common.db import get_connection


def read_conn():
    return get_connection(read_only=True)


def write_conn():
    return get_connection()


def _fetchall(sql: str, params=()):
    with closing(read_conn()) as conn:
        return conn.execute(sql, params).fetchall()


def _fetchone(sql: str, params=()):
    with closing(read_conn()) as conn:
        return conn.execute(sql, params).fetchone()


# ---- reads (read-only connection) ----
def search_products(q: str):
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return _fetchall(
        "SELECT id, name, description, price FROM products WHERE name LIKE ? ESCAPE '\\'",
        (f"%{escaped}%",),
    )


def find_user_for_login(username: str):
    return _fetchone(
        "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
    )


def get_product(product_id: int):
    return _fetchone("SELECT * FROM products WHERE id = ?", (product_id,))


def get_reviews(product_id: int):
    return _fetchall(
        "SELECT r.rating, r.body, r.created_at, u.username FROM reviews r "
        "JOIN users u ON u.id = r.user_id WHERE r.product_id = ? ORDER BY r.id",
        (product_id,),
    )


def list_orders(user_id: int):
    return _fetchall(
        "SELECT public_id AS ref, total, status, created_at FROM orders "
        "WHERE user_id = ? ORDER BY id",
        (user_id,),
    )


def get_order_by_public_id(public_id: str):
    return _fetchone(
        "SELECT o.*, o.public_id AS ref, u.username, u.email, u.shipping_address "
        "FROM orders o JOIN users u ON u.id = o.user_id WHERE o.public_id = ?",
        (public_id,),
    )


def get_order_items(order_id: int):
    return _fetchall(
        "SELECT p.name, i.quantity, i.unit_price FROM order_items i "
        "JOIN products p ON p.id = i.product_id WHERE i.order_id = ?",
        (order_id,),
    )


def get_order_owner(order_id: int):
    row = _fetchone("SELECT user_id FROM orders WHERE id = ?", (order_id,))
    return row["user_id"] if row else None


# ---- writes (the only functions that use a writable connection) ----
def add_review(product_id: int, user_id: int, rating: int, body: str) -> None:
    with closing(write_conn()) as conn:
        with conn:
            conn.execute(
                "INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
                (product_id, user_id, rating, body),
            )


def update_account(user_id: int, email: str, address: str) -> None:
    with closing(write_conn()) as conn:
        with conn:
            conn.execute(
                "UPDATE users SET email = ?, shipping_address = ? WHERE id = ?",
                (email, address, user_id),
            )

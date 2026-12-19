"""Create and populate data/shop.db with demo data and PDF invoices. Safe to re-run."""
import gc
import uuid
from contextlib import closing
from werkzeug.security import generate_password_hash

from app.common.db import DB_PATH, get_connection, init_db
from app.common.invoices import generate_invoices

# Demo-only credentials. Never reuse these anywhere real.
USERS = [
    ("alice", "alice@example.com", "12 Example St, District 1", "alice-demo-pw", "customer"),
    ("bob",   "bob@example.com",   "34 Sample Rd, District 3",  "bob-demo-pw",   "customer"),
    ("admin", "admin@example.com", "1 Admin Plaza, District 1", "admin-demo-pw", "admin"),
]

PRODUCTS = [
    ("Wireless Mouse",      "Ergonomic 2.4GHz wireless mouse",       19.99, 100),
    ("Mechanical Keyboard", "Tenkeyless keyboard with brown switches", 79.50, 50),
    ("USB-C Hub",           "7-in-1 hub with HDMI and card reader",   34.90, 75),
    ("Laptop Stand",        "Adjustable aluminium laptop stand",      28.00, 60),
    ("Webcam 1080p",        "Full HD webcam with built-in mic",       45.00, 40),
    ("Noise-Cancelling Headphones", "Over-ear Bluetooth headphones", 129.00, 25),
]

REVIEWS = [  # (product_id, user_id, rating, body)
    (1, 1, 5, "Great mouse, battery lasts months."),
    (1, 2, 4, "Comfortable, scroll wheel is a bit loud."),
    (2, 2, 5, "Love the typing feel."),
    (5, 1, 3, "Decent picture, average microphone."),
]

ORDERS = [  # (user_id, [(product_id, qty), ...])
    (1, [(1, 1), (3, 1)]),   # alice, order 1
    (1, [(2, 1)]),           # alice, order 2
    (2, [(6, 1), (4, 2)]),   # bob,   order 3
]


TABLES = ["order_items", "orders", "reviews", "sessions", "products", "users"]


def reset_db() -> None:
    """Empty every table WITHOUT deleting the file.

    Windows refuses to delete a file another connection still has open
    (WinError 32), so we clear the tables instead.
    """
    gc.collect()  # release any connections left open by earlier requests
    init_db()
    conn = get_connection()
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")
        conn.execute("DELETE FROM sqlite_sequence")
        conn.commit()
    finally:
        conn.close()


def seed() -> None:
    reset_db()
    with closing(get_connection()) as conn:
        with conn:
            conn.executemany(
                "INSERT INTO users (username, email, shipping_address, password_hash, role) "
                "VALUES (?, ?, ?, ?, ?)",
                [(u, e, a, generate_password_hash(pw), r) for u, e, a, pw, r in USERS],
            )
            conn.executemany(
                "INSERT INTO products (name, description, price, stock) VALUES (?, ?, ?, ?)",
                PRODUCTS,
            )
            conn.executemany(
                "INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
                REVIEWS,
            )
            prices = {i + 1: p[2] for i, p in enumerate(PRODUCTS)}
            for user_id, items in ORDERS:
                total = sum(prices[pid] * qty for pid, qty in items)
                cur = conn.execute(
                    "INSERT INTO orders (public_id, user_id, total) VALUES (?, ?, ?)",
                    (str(uuid.uuid4()), user_id, round(total, 2)),
                )
                conn.executemany(
                    "INSERT INTO order_items (order_id, product_id, quantity, unit_price) "
                    "VALUES (?, ?, ?, ?)",
                    [(cur.lastrowid, pid, qty, prices[pid]) for pid, qty in items],
                )
    generate_invoices()
    print(f"Seeded {DB_PATH}")


if __name__ == "__main__":
    seed()

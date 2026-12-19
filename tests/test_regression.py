"""Legitimate use must still work on the HARDENED app (security must not break the shop).

    python -m pytest tests/test_regression.py -v
"""
from contextlib import closing

import pytest

from app.common.db import get_connection
from app.common.seed import seed
from app.common.session_store import create_session, get_user_by_session
from app.hardened.app import create_app
from tests.helpers import csrf_token, login, order_ref


@pytest.fixture()
def client():
    seed()
    return create_app().test_client()


def test_login_and_logout(client):
    assert login(client, "alice", "alice-demo-pw").status_code == 302
    assert b"Signed in as alice" in client.get("/").data
    token = csrf_token(client, "/")
    assert client.post("/logout", data={"csrf_token": token}).status_code == 302
    assert client.get("/account").status_code == 302


def test_wrong_password_rejected(client):
    assert login(client, "alice", "wrong").status_code == 401


def test_unknown_user_rejected(client):
    assert login(client, "nobody", "whatever").status_code == 401


def test_search_finds_products_and_handles_apostrophes(client):
    assert b"Wireless Mouse" in client.get("/search", query_string={"q": "mouse"}).data
    r = client.get("/search", query_string={"q": "O'Brien"})
    assert r.status_code == 200 and b"No results" in r.data


def test_search_treats_percent_as_a_literal(client):
    assert b"No results" in client.get("/search", query_string={"q": "%"}).data


def test_plain_review_is_saved_and_shown(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client, "/products/1")
    r = client.post("/products/1/reviews",
                    data={"rating": "4", "body": "Works well, I'd buy again.", "csrf_token": token})
    assert r.status_code == 302
    assert "Works well, I&#39;d buy again." in client.get("/products/1").get_data(as_text=True)


def test_review_with_symbols_is_kept_as_text(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client, "/products/1")
    client.post("/products/1/reviews",
                data={"rating": "5", "body": "I <3 this & that", "csrf_token": token})
    assert "I &lt;3 this &amp; that" in client.get("/products/1").get_data(as_text=True)


def test_review_requires_login(client):
    assert client.post("/products/1/reviews", data={"rating": "5", "body": "hi"}).status_code == 302


def test_orders_list_uses_uuid_links(client):
    login(client, "alice", "alice-demo-pw")
    page = client.get("/orders").get_data(as_text=True)
    assert order_ref(1) in page and order_ref(2) in page and order_ref(3) not in page


def test_owner_can_download_own_invoice(client):
    login(client, "alice", "alice-demo-pw")
    r = client.get("/invoice/download", query_string={"file": "invoice_1.pdf"})
    assert r.status_code == 200 and r.data.startswith(b"%PDF")


def test_account_update_with_valid_token(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client)
    r = client.post("/account/update",
                    data={"email": "alice.new@example.com", "shipping_address": "99 New Street, District 2",
                          "csrf_token": token})
    assert r.status_code == 302
    assert b"alice.new@example.com" in client.get("/account").data


def test_account_update_rejects_invalid_email(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client)
    r = client.post("/account/update",
                    data={"email": "not-an-email", "shipping_address": "99 New Street", "csrf_token": token})
    assert r.status_code == 400


def test_expired_sessions_are_purged_during_login(client):
    expired_sid = "expired-session-test"
    with closing(get_connection()) as conn:
        with conn:
            conn.execute(
                "INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)",
                (expired_sid, 1, "2000-01-01 00:00:00"),
            )

    assert login(client, "alice", "alice-demo-pw").status_code == 302
    with closing(get_connection()) as conn:
        assert conn.execute("SELECT 1 FROM sessions WHERE id = ?", (expired_sid,)).fetchone() is None


def test_session_user_does_not_include_password_hash(client):
    user = get_user_by_session(create_session(1))
    assert user is not None
    assert "password_hash" not in user.keys()


def test_catalog_prices_use_money_format(client):
    page = client.get("/").get_data(as_text=True)
    assert "$79.50" in page
    assert "$129.00" in page

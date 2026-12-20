"""Proves each attack (A01-A07) is BLOCKED by the hardened app.

Run from the repo root (stop any running server first):
    python -m pytest tests/test_hardened.py -v
"""
import json
import sqlite3
from contextlib import closing
from logging.handlers import RotatingFileHandler

import pytest

from app.common.db import get_connection
from app.common.seed import seed
from app.common.session_store import get_user_by_session
from app.hardened.app import create_app
from app.hardened.security import audit, db_access
from tests.helpers import csrf_token, login, order_ref


@pytest.fixture()
def client():
    seed()
    return create_app().test_client()


def audit_lines():
    return audit.LOG_PATH.read_text(encoding="utf-8").splitlines() if audit.LOG_PATH.exists() else []


# ---- T01 / A01, A02: SQL injection (C06 + C01 + C07) ----
def test_a01_union_injection_returns_nothing(client):
    payload = "zzz' UNION SELECT id, username, password_hash, 0 FROM users --"
    r = client.get("/search", query_string={"q": payload})
    assert r.status_code == 200
    assert b"scrypt:" not in r.data and b"No results" in r.data


def test_a01_boolean_injection_is_treated_as_text(client):
    r = client.get("/search", query_string={"q": "x' OR '1'='1"})
    assert b"No results" in r.data


def test_a01_suspicious_search_is_audited(client):
    before = len(audit_lines())
    client.get("/search", query_string={"q": "zzz' UNION SELECT 1,2,3,4 --"})
    assert any("suspicious_search" in line for line in audit_lines()[before:])


def test_a02_login_injection_rejected(client):
    r = login(client, "admin' --", "anything")
    assert r.status_code == 401
    assert "sid_h" not in r.headers.get("Set-Cookie", "")


def test_a02_login_without_origin_or_referer_is_blocked(client):
    r = client.post("/login", data={"username": "alice", "password": "alice-demo-pw"})
    assert r.status_code == 403
    assert r.data == b"Request blocked."
    assert "sid_h" not in r.headers.get("Set-Cookie", "")


def test_c07_read_connection_cannot_write(client):
    with closing(db_access.read_conn()) as conn:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM products")


def test_hardened_login_rotates_existing_session(client):
    assert login(client, "alice", "alice-demo-pw").status_code == 302
    old_sid = client.get_cookie("sid_h").value

    token = csrf_token(client, "/login")
    response = client.post(
        "/login",
        data={"username": "alice", "password": "alice-demo-pw", "csrf_token": token},
        headers={"Origin": "http://localhost"},
    )
    assert response.status_code == 302
    new_sid = client.get_cookie("sid_h").value

    assert new_sid != old_sid
    assert get_user_by_session(old_sid) is None
    assert get_user_by_session(new_sid)["username"] == "alice"


def test_audit_log_is_json_lines_clips_values_and_rotates():
    audit.log_event("audit_test", payload="x" * 250)
    entry = json.loads(audit.LOG_PATH.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["event"] == "audit_test"
    assert len(entry["payload"]) == 200

    audit._ensure_handler()
    handler = next(item for item in audit._logger.handlers if isinstance(item, RotatingFileHandler))
    assert handler.maxBytes == 1_000_000
    assert handler.backupCount == 5


# ---- T02 / A04: stored XSS (C06 + C02 + CSP) ----
def test_a04_script_is_stripped_on_write_and_not_rendered(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client)
    client.post("/products/1/reviews",
                data={"rating": "5", "body": "<script>alert(1)</script>nice", "csrf_token": token})
    page = client.get("/products/1").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page and "nice" in page


def test_a04_output_escaping_holds_even_if_bad_data_is_stored(client):
    # Simulates legacy/bypassed data: layer 2 must still neutralise it.
    db_access.add_review(1, 1, 5, "<script>alert(2)</script>")
    page = client.get("/products/1").get_data(as_text=True)
    assert "<script>alert(2)</script>" not in page
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in page


def test_a04_csp_blocks_inline_script(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp.split("style-src")[0]
    assert client.get("/").headers["X-Content-Type-Options"] == "nosniff"


def test_hardened_csp_allows_styles_only_from_self(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    style_source = next(part.strip() for part in csp.split(";") if part.strip().startswith("style-src "))
    assert style_source == "style-src 'self'"
    assert "'unsafe-inline'" not in csp


def test_authenticated_html_is_not_stored(client):
    login(client, "alice", "alice-demo-pw")
    response = client.get("/account")
    assert response.status_code == 200
    assert "no-store" in response.headers["Cache-Control"]


def test_static_assets_are_cached_for_one_hour(client):
    response = client.get("/static/style.css")
    assert response.status_code == 200
    assert "max-age=3600" in response.headers["Cache-Control"]


def test_shared_ui_links_external_css_without_inline_assets(client):
    page = client.get("/").get_data(as_text=True)
    assert 'href="/static/style.css"' in page
    assert "<style" not in page and "<script" not in page and "style=" not in page
    assert "HARDENED BUILD" in page
    assert len(client.get("/static/style.css").data) < 10_000


# ---- A07: cookie flags (contributing weakness of T02) ----
def test_a07_cookie_is_httponly_and_samesite_strict(client):
    cookie = login(client, "alice", "alice-demo-pw").headers["Set-Cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


# ---- T04 / A05: IDOR (C04) ----
def test_a05_sequential_id_no_longer_works(client):
    login(client, "bob", "bob-demo-pw")
    assert client.get("/orders/1").status_code == 404


def test_a05_other_customers_uuid_is_denied_and_audited(client):
    login(client, "bob", "bob-demo-pw")
    before = len(audit_lines())
    r = client.get(f"/orders/{order_ref(1)}")  # alice's order
    assert r.status_code == 404 and b"alice@example.com" not in r.data
    assert any("idor_blocked" in line for line in audit_lines()[before:])


def test_a05_owner_can_still_open_own_order(client):
    login(client, "alice", "alice-demo-pw")
    assert client.get(f"/orders/{order_ref(1)}").status_code == 200


# ---- T05 / A03: CSRF (C05) ----
def test_a03_post_without_token_is_blocked(client):
    login(client, "alice", "alice-demo-pw")
    r = client.post("/account/update",
                    data={"email": "attacker@evil.example", "shipping_address": "Attacker Street 1"},
                    headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    assert b"alice@example.com" in client.get("/account").data


def test_a03_valid_token_from_foreign_origin_is_blocked(client):
    login(client, "alice", "alice-demo-pw")
    token = csrf_token(client)
    r = client.post("/account/update",
                    data={"email": "attacker@evil.example", "shipping_address": "Attacker Street 1",
                          "csrf_token": token},
                    headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_a03_bad_token_is_blocked(client):
    login(client, "alice", "alice-demo-pw")
    r = client.post("/account/update",
                    data={"email": "a@b.example", "shipping_address": "Some Street 1",
                          "csrf_token": "0" * 64})
    assert r.status_code == 403


# ---- T03 / A06: command injection + traversal (C03) ----
def test_a06_command_injection_is_not_executed(client):
    login(client, "alice", "alice-demo-pw")
    r = client.get("/invoice/download", query_string={"file": "nope.pdf & echo INJECTED"})
    assert r.status_code == 404 and b"INJECTED" not in r.data


def test_a06_path_traversal_is_blocked(client):
    login(client, "alice", "alice-demo-pw")
    for name in ("../shop.db", "..\\shop.db", "/etc/passwd", "invoice_1.pdf/../../shop.db"):
        assert client.get("/invoice/download", query_string={"file": name}).status_code == 404


def test_a06_invoice_of_another_customer_is_denied(client):
    login(client, "bob", "bob-demo-pw")
    assert client.get("/invoice/download", query_string={"file": "invoice_1.pdf"}).status_code == 404


def test_a06_invoice_requires_login(client):
    assert client.get("/invoice/download", query_string={"file": "invoice_1.pdf"}).status_code == 302


# ---- generic error pages ----
def test_errors_do_not_leak_details(client):
    r = client.get("/search", query_string={"q": "x" * 500})
    assert r.status_code == 400 and r.data == b"Invalid input."

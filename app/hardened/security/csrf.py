"""C05: CSRF defence - Origin check plus a per-session token.

Layer 1: Origin/Referer must match this site when the browser sends them.
Layer 2: every state-changing request from a logged-in user needs a token
         derived from the session id with a server-side secret (HMAC).
Layer 3: the session cookie is SameSite=Strict (see sessions.py).
"""
import hashlib
import hmac
from urllib.parse import urlsplit


def make_token(secret: bytes, sid: str) -> str:
    return hmac.new(secret, sid.encode(), hashlib.sha256).hexdigest()


def valid_token(secret: bytes, sid, supplied) -> bool:
    if not sid or not supplied:
        return False
    return hmac.compare_digest(make_token(secret, sid), supplied)


def same_origin(req) -> bool:
    # Behind a reverse proxy, configure the proxy to pass the real Host header.
    expected = req.host_url.rstrip("/")
    origin = req.headers.get("Origin")
    if origin is not None:
        return origin == expected  # also rejects the opaque origin "null"
    referer = req.headers.get("Referer")
    if referer:
        parts = urlsplit(referer)
        return f"{parts.scheme}://{parts.netloc}" == expected
    return True  # no header sent: the token check still applies

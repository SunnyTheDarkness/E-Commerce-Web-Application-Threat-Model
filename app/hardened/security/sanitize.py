"""C06: input validation and sanitisation (layer 1 for most attacks).

Validation rejects what should never be sent; sanitisation cleans what is
stored. Neither is trusted on its own: parameterised queries (C01) and output
escaping (C02) still apply behind it.
"""
import re
import unicodedata


class ValidationError(ValueError):
    """Raised when input is rejected."""


CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HTML_TAG = re.compile(r"<[^>]*>")
USERNAME = re.compile(r"[A-Za-z0-9_.\-]{1,32}")
EMAIL = re.compile(r"[^@\s<>\"'`]{1,64}@[^@\s<>\"'`]{1,190}\.[^@\s<>\"'`]{2,24}")

# Used only to RAISE AUDIT EVENTS, never to decide whether a request is safe.
SUSPICIOUS = re.compile(
    r"(\bunion\b\s+\bselect\b|--|;|/\*|\bor\b\s+\S+\s*=\s*\S+|<\s*script|\.\./|[&|`$]\s*\w)",
    re.IGNORECASE,
)


def clean_text(value, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValidationError("expected text")
    value = unicodedata.normalize("NFKC", value)  # fold look-alike characters first
    value = CONTROL_CHARS.sub("", value).strip()
    if len(value) > max_len:
        raise ValidationError("too long")
    return value


def looks_malicious(text: str) -> bool:
    return bool(SUSPICIOUS.search(text or ""))


def validate_search_query(q) -> str:
    return clean_text(q or "", 100)


def validate_username(username) -> str:
    username = clean_text(username or "", 32)
    if not USERNAME.fullmatch(username):
        raise ValidationError("bad username")
    return username


def validate_password(password) -> str:
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        raise ValidationError("bad password")
    return password


def validate_rating(value) -> int:
    try:
        rating = int(value)
    except (TypeError, ValueError):
        raise ValidationError("bad rating")
    if not 1 <= rating <= 5:
        raise ValidationError("rating out of range")
    return rating


def sanitize_review(body) -> str:
    """Sanitise on write: strip control characters and anything tag-shaped."""
    cleaned = HTML_TAG.sub("", clean_text(body, 2000)).strip()
    if not 1 <= len(cleaned) <= 1000:
        raise ValidationError("review length")
    return cleaned


def validate_email(email) -> str:
    email = clean_text(email, 254)
    if not EMAIL.fullmatch(email):
        raise ValidationError("bad email")
    return email


def validate_address(address) -> str:
    address = clean_text(address, 200)
    if len(address) < 5 or "<" in address or ">" in address:
        raise ValidationError("bad address")
    return address

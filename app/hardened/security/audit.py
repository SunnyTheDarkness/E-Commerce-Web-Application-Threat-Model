"""Audit log: one JSON line per security-relevant event (data/audit.log).

Layer 3 (detection/containment) for every attack: blocked attempts are
recorded so they can be reviewed. Values are clipped and JSON-encoded, so a
payload containing newlines cannot forge extra log lines.
"""
import json
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime, timezone

from flask import g, has_request_context, request

from app.common.db import ROOT

LOG_PATH = ROOT / "data" / "audit.log"
_logger = logging.getLogger("shop.audit")


def _ensure_handler() -> None:
    if not _logger.handlers:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            LOG_PATH, maxBytes=1_000_000, backupCount=5, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        _logger.addHandler(handler)
        _logger.setLevel(logging.INFO)
        _logger.propagate = False


def _clip(value, limit: int = 200):
    return value[:limit] if isinstance(value, str) else value


def log_event(event: str, **details) -> None:
    _ensure_handler()
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event}
    if has_request_context():
        user = g.get("user")
        entry.update(
            ip=request.remote_addr,
            method=request.method,
            path=request.path,
            user=user["username"] if user else None,
        )
    entry.update({k: _clip(v) for k, v in details.items()})
    _logger.info(json.dumps(entry, default=str))

"""Anonymous visitor ids and stateless daily salts.

The raw IP and user agent exist only inside visitor_id(); they are never
written to the database, logs or responses.

The daily salt is derived, not stored: VISITOR_SALT_SECRET comes only from the
environment (missing/blank fails startup), and for each UTC day

    daily_salt = HMAC-SHA256(VISITOR_SALT_SECRET, "salt:" + YYYY-MM-DD)

is cached in-process.  No Redis key, database row or filesystem file holds the
secret, so a compromised datastore cannot reveal it.  A leaked daily salt still
only exposes same-day linkability because the next UTC date derives a new one.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import date
from functools import lru_cache

from app.config import ConfigError, get_settings


def visitor_id(ip_value: str, ua_value: str, salt_value: str) -> str:
    """HMAC-SHA256(ip|ua, key=daily salt), truncated to 32 hex characters.

    The salt is the HMAC key, not a concatenated suffix, so length extension
    and prefix-collision tricks do not apply.  The raw IP and user agent live
    only in this call frame; neither is stored or logged.
    """
    material = f"{ip_value}|{ua_value}".encode("utf-8")
    return hmac.new(salt_value.encode("utf-8"), material, hashlib.sha256).hexdigest()[:32]


def mask(value: str) -> str:
    """Return a short, non-reversible marker for log lines."""
    if not value:
        return "-"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def _effective_secret(secret: str | None) -> str:
    value = secret if secret is not None else get_settings().visitor_salt_secret
    if not value or not value.strip():
        raise ConfigError("VISITOR_SALT_SECRET is required")
    return value


@lru_cache(maxsize=64)
def _daily_salt(secret: str, day: date) -> str:
    message = f"salt:{day.isoformat()}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()[:32]


def daily_salt(day: date, secret: str | None = None) -> str:
    """Derive the UTC-day HMAC key from the env root secret.

    Passing ``secret`` is for tests and offline checks; production never
    passes it, so the value always comes from VISITOR_SALT_SECRET.
    """
    return _daily_salt(_effective_secret(secret), day)

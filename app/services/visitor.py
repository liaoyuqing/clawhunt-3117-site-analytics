"""Anonymous visitor ids and a Redis-backed daily salt.

The raw IP and user agent exist only inside visitor_id(); they are never
written to the database, logs or responses.

The salt is runtime data, not configuration: for each UTC day a new 32-byte
random value is generated with secrets.token_hex(32) and stored in Redis at

    visitor:salt:<YYYY-MM-DD>

with a TTL that ends at the next UTC midnight.  The Redis URL is configuration
and therefore comes from the environment.  If Redis is unavailable the caller
gets SaltStoreError and the collector fails the request; it never derives a
fallback salt from a built-in secret.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Protocol

from app.config import get_settings

SALT_KEY_PREFIX = "visitor:salt:"
SALT_BYTES = 32


class SaltStoreError(RuntimeError):
    """The Redis salt store is unavailable or returned no value."""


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


def _next_utc_midnight(day: date) -> datetime:
    return datetime.combine(day + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)


class SaltStore(Protocol):
    def server_now(self) -> datetime: ...

    def get_or_create(self, day: date) -> str: ...


class RedisSaltStore:
    """One random salt per UTC day, shared by all collector processes."""

    def __init__(self, client) -> None:
        self._client = client

    def server_now(self) -> datetime:
        """Redis TIME is the authoritative UTC clock for the TTL."""
        try:
            seconds, microseconds = self._client.time()
        except Exception as exc:
            raise SaltStoreError("Redis TIME failed") from exc
        return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(
            microsecond=microseconds
        )

    def get_or_create(self, day: date) -> str:
        key = f"{SALT_KEY_PREFIX}{day.isoformat()}"
        try:
            existing = self._client.get(key)
            if existing:
                return existing.decode("utf-8") if isinstance(existing, bytes) else existing
            candidate = secrets.token_hex(SALT_BYTES)
            ttl = max(1, int((_next_utc_midnight(day) - self.server_now()).total_seconds()))
            self._client.set(key, candidate, nx=True, ex=ttl)
            stored = self._client.get(key)
        except Exception as exc:
            raise SaltStoreError("Redis salt store unavailable") from exc
        if not stored:
            raise SaltStoreError("Redis salt store returned no value")
        return stored.decode("utf-8") if isinstance(stored, bytes) else stored


class InMemorySaltStore:
    """Test double with the same per-day contract; never used in production."""

    def __init__(self, clock=None) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._values: dict[str, str] = {}

    def server_now(self) -> datetime:
        return self._clock()

    def get_or_create(self, day: date) -> str:
        key = f"{SALT_KEY_PREFIX}{day.isoformat()}"
        if key not in self._values:
            self._values[key] = secrets.token_hex(SALT_BYTES)
        return self._values[key]


def get_salt_store() -> SaltStore:
    """Build the production Redis store from the environment URL."""
    try:
        from redis import Redis

        client = Redis.from_url(
            get_settings().redis_url,
            decode_responses=True,
            socket_connect_timeout=1.0,
            socket_timeout=1.0,
        )
    except Exception as exc:
        raise SaltStoreError("Redis salt store configuration is invalid") from exc
    return RedisSaltStore(client)

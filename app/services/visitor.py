"""Anonymous visitor ids and the daily salt store.

The raw IP and user agent exist only inside visitor_id(); they are never
written to the database, logs or responses.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from datetime import date, datetime, time, timedelta, timezone
from functools import lru_cache

from app.config import get_settings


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


def _ttl_until_next_day(day: date, now: datetime | None = None) -> int:
    """Seconds from now until the next UTC midnight of ``day``.

    The day boundary is 00:00 UTC, never the site-local midnight: ``day`` is
    always a UTC date (``datetime.now(timezone.utc).date()``), the Redis key
    carries that same UTC date, and this TTL ends exactly at the next 00:00
    UTC.  Key and TTL therefore share one boundary, so every request inside a
    UTC day reads the same salt and the visitor id stays stable for that whole
    day; the rotation happens only when the UTC date changes.  The 60 second
    floor keeps a salt created at 23:59:59 from expiring immediately.
    """
    now = now or datetime.now(timezone.utc)
    tomorrow = datetime.combine(day + timedelta(days=1), time.min, tzinfo=timezone.utc)
    return max(60, int((tomorrow - now).total_seconds()))


class SaltStore:
    """Interface for the per-day salt used by the visitor hash."""

    def server_now(self) -> datetime:
        """UTC time from the salt backend, never from the local process clock."""
        raise NotImplementedError

    def get_or_create(self, day: date) -> str:
        raise NotImplementedError


class InMemorySaltStore(SaltStore):
    """Deterministic store for tests; production uses RedisSaltStore.

    It mirrors the Redis contract: one value per UTC date, no expiry inside the
    day, a different value for the next UTC date.
    """

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._values: dict[date, str] = {}
        self.expires_at: dict[date, datetime] = {}
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def server_now(self) -> datetime:
        return self._clock()

    def get_or_create(self, day: date) -> str:
        if day not in self._values:
            self._values[day] = secrets.token_hex(16)
            now = self.server_now()
            self.expires_at[day] = now + timedelta(
                seconds=_ttl_until_next_day(day, now=now)
            )
        return self._values[day]


class RedisSaltStore(SaltStore):
    """Redis-backed salt with SET NX EX semantics.

    Key: analytics:salt:{YYYY-MM-DD} where the date is the UTC date.  The value
    is 32 hex characters and the TTL is _ttl_until_next_day(), i.e. the exact
    number of seconds to the next 00:00 UTC.  Key date and TTL use the same
    boundary, so a salt is created once per UTC day, is never discarded before
    that boundary, and rotates only when the UTC date changes.  Site-local time
    zones do not move either boundary.
    """

    def __init__(self, client, prefix: str = "analytics:salt:") -> None:
        self._client = client
        self._prefix = prefix

    def _key(self, day: date) -> str:
        return f"{self._prefix}{day.isoformat()}"

    def server_now(self) -> datetime:
        """Redis TIME is the authoritative UTC clock for the salt date."""
        seconds, microseconds = self._client.time()
        return datetime.fromtimestamp(int(seconds), tz=timezone.utc).replace(
            microsecond=int(microseconds)
        )

    def get_or_create(self, day: date) -> str:
        key = self._key(day)
        current = self._client.get(key)
        if current:
            return current.decode() if isinstance(current, bytes) else str(current)
        candidate = secrets.token_hex(16)
        ttl = _ttl_until_next_day(day, now=self.server_now())
        if self._client.set(key, candidate, nx=True, ex=ttl):
            return candidate
        current = self._client.get(key)
        if not current:
            raise RuntimeError("salt rotation lost a race; retry the request")
        return current.decode() if isinstance(current, bytes) else str(current)


@lru_cache
def get_salt_store() -> SaltStore:
    settings = get_settings()
    if settings.redis_url.startswith("memory://"):
        return InMemorySaltStore()
    from redis import Redis  # imported lazily so tests need no Redis server

    client = Redis.from_url(settings.redis_url, decode_responses=True)
    return RedisSaltStore(client, settings.salt_key_prefix)

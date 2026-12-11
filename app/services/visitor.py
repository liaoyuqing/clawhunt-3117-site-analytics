"""Anonymous visitor ids and a Redis-backed daily salt.

The raw IP and user agent exist only inside visitor_id(); they are never
written to the database, logs or responses.

The salt is runtime data, not configuration: for each UTC day a new 32-byte
random value is generated with secrets.token_hex(32) and stored in Redis at

    visitor:salt:<YYYY-MM-DD>

with a TTL that ends at the next UTC midnight.  The value written to Redis is
an envelope ciphertext (AES-256-GCM with a random 96-bit nonce), never the
plaintext salt: a Redis dump alone does not reveal the daily salts and cannot
re-derive visitor ids.  The wrapping key SALT_AT_REST_KEY is static deployment
configuration; it is not a salt, never substitutes for the daily salt, and a
missing key stops the application at startup.  If Redis is unavailable the
caller gets SaltStoreError and the collector fails closed; it never derives a
fallback salt from a built-in secret.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import ConfigError, get_settings, require_salt_at_rest_key

SALT_KEY_PREFIX = "visitor:salt:"
SALT_BYTES = 32
SALT_CIPHER_PREFIX = "v1:"
SALT_CIPHER_AAD = b"site-analytics-visitor-salt-v1"
SALT_NONCE_BYTES = 12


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


def _as_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


class SaltCipher:
    """AES-256-GCM envelope for the plaintext salt before it reaches Redis."""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ConfigError("SALT_AT_REST_KEY must decode to exactly 32 bytes")
        self._aead = AESGCM(master_key)

    def encrypt(self, salt: str) -> str:
        nonce = os.urandom(SALT_NONCE_BYTES)
        sealed = self._aead.encrypt(nonce, salt.encode("utf-8"), SALT_CIPHER_AAD)
        token = base64.urlsafe_b64encode(nonce + sealed).decode("ascii")
        return SALT_CIPHER_PREFIX + token

    def decrypt(self, token: str) -> str:
        text = _as_text(token)
        if not text.startswith(SALT_CIPHER_PREFIX):
            raise SaltStoreError("stored salt is not an encrypted envelope")
        try:
            raw = base64.urlsafe_b64decode(text[len(SALT_CIPHER_PREFIX):].encode("ascii"))
        except Exception as exc:
            raise SaltStoreError("stored salt envelope is malformed") from exc
        if len(raw) <= SALT_NONCE_BYTES:
            raise SaltStoreError("stored salt envelope is truncated")
        try:
            plain = self._aead.decrypt(
                raw[:SALT_NONCE_BYTES], raw[SALT_NONCE_BYTES:], SALT_CIPHER_AAD
            )
        except (InvalidTag, ValueError) as exc:
            raise SaltStoreError(
                "stored salt cannot be decrypted with the configured SALT_AT_REST_KEY"
            ) from exc
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SaltStoreError("stored salt envelope is not UTF-8") from exc


class SaltStore(Protocol):
    def server_now(self) -> datetime: ...

    def get_or_create(self, day: date) -> str: ...


class RedisSaltStore:
    """One random salt per UTC day, shared by all collector processes."""

    def __init__(self, client, cipher: SaltCipher) -> None:
        self._client = client
        self._cipher = cipher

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
                return self._cipher.decrypt(_as_text(existing))
            candidate = secrets.token_hex(SALT_BYTES)
            encrypted = self._cipher.encrypt(candidate)
            ttl = max(1, int((_next_utc_midnight(day) - self.server_now()).total_seconds()))
            self._client.set(key, encrypted, nx=True, ex=ttl)
            stored = self._client.get(key)
        except SaltStoreError:
            raise
        except Exception as exc:
            raise SaltStoreError("Redis salt store unavailable") from exc
        if not stored:
            raise SaltStoreError("Redis salt store returned no value")
        return self._cipher.decrypt(_as_text(stored))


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
    """Build the production Redis store from the environment URL and key."""
    try:
        from redis import Redis

        client = Redis.from_url(
            get_settings().redis_url,
            decode_responses=True,
            socket_connect_timeout=1.0,
            socket_timeout=1.0,
        )
        cipher = SaltCipher(require_salt_at_rest_key())
    except ConfigError:
        raise
    except Exception as exc:
        raise SaltStoreError("Redis salt store configuration is invalid") from exc
    return RedisSaltStore(client, cipher)

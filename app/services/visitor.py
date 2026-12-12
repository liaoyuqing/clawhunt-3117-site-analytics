"""Anonymous visitor ids and a Redis-backed daily salt.

The raw IP and user agent exist only inside visitor_id(); the IP hash and the
UA hash are computed separately with SHA-256 and combined with the daily salt
inside a namespaced UUIDv5.  Neither component hash nor the raw values are
written to the database, logs or responses.

The salt is runtime data, not configuration: each UTC day gets a new 32-byte
random value generated lazily by the first request of that day with
secrets.token_hex(32), and stored in Redis at

    site:analytics:salt:<YYYY-MM-DD>

with a TTL that ends 60 seconds after the next UTC midnight.  No background job
or operator action is involved: the request path itself creates the salt for
the current UTC date, and the previous day expires naturally.  The value written to Redis is
an envelope ciphertext (AES-256-GCM with a random 96-bit nonce), never the
plaintext salt: a Redis dump alone does not reveal the daily salts and cannot
re-derive visitor ids.  The header is ``v1:<key-id>:<base64(nonce||ct)>``; the
key id selects the wrapping key, so old and new keys can coexist during a
rotation.

The wrapping key is the required ``SALT_AT_REST_KEY`` environment secret, not
the daily salt and not derived from DATABASE_URL, so a database credential leak
does not expose the Redis envelope.  If the key that wrote an envelope is not in
the ring, the store discards the unusable envelope, generates a fresh daily
salt, stores only its ciphertext and fails that request closed (503); it never
falls back to plaintext or keeps using the old salt.  If the old key is
configured as SALT_AT_REST_KEY_PREVIOUS, the salt is decrypted and immediately
re-wrapped with the primary key instead.  If Redis is unavailable the caller
gets SaltStoreError and the collector fails closed with 503; the HKDF path is
only reachable through the explicit ALLOW_DEGRADED_SALT=1 switch, which is
meant for single-instance local development.

The AES-256-GCM wrapping key is used only for the static envelope around the
Redis value.  The daily salt used by ``visitor_id`` is the independently
generated 32-byte random value itself; it is separate from the wrapping key
and not derived from it.  A Redis flush therefore loses the
current day's salt (and only that day's visitor continuity), not the wrapping
key.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import os
import secrets
import uuid
from collections.abc import Iterable, Mapping
from datetime import date, datetime, timedelta, timezone
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import (
    ConfigError,
    Settings,
    get_settings,
    require_salt_at_rest_key,
    resolve_salt_keys,
    salt_key_id,
)

SALT_KEY_PREFIX = "site:analytics:salt:"
SALT_BYTES = 32
SALT_CIPHER_PREFIX = "v1:"
SALT_CIPHER_AAD = b"site-analytics-visitor-salt-v1"
SALT_NONCE_BYTES = 12
SALT_KDF_SALT = b"site-analytics/visitor-salt"

# Fixed namespace for the deterministic visitor id.  uuid5 derives the value
# from this namespace plus the daily salt and both component hashes, so the
# version and variant bits are set by the standard, not overwritten by hand.
VISITOR_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "clawhunt:site-analytics:visitor")

logger = logging.getLogger(__name__)

UA_MAX_LENGTH = 512

# Process-local counter exposed for tests and diagnostics.  A fresh daily salt
# is created on the first request of the UTC day and again if Redis lost the
# key (for example after a flush); both paths increment this counter.
SALT_REGENERATED_TOTAL = 0


def salt_regenerated_total() -> int:
    """Return how many times this process generated a new daily salt."""
    return SALT_REGENERATED_TOTAL


def reset_salt_regenerated_total() -> None:
    """Reset the process-local counter (tests and diagnostics only)."""
    global SALT_REGENERATED_TOTAL
    SALT_REGENERATED_TOTAL = 0


class SaltStoreError(RuntimeError):
    """The Redis salt store is unavailable or returned no usable value."""


def normalize_input(ip_value: str, ua_value: str) -> tuple[str, str]:
    """Validate/limit collector inputs before hashing.

    The IP is parsed with the stdlib; an invalid value becomes empty so it can
    never be used as an attacker-chosen hash component.  The UA is stripped of
    control characters, whitespace-normalised and capped at 512 characters.
    These are collector inputs, not authenticated identities.
    """
    raw_ip = (ip_value or "").strip()
    try:
        ip = str(ipaddress.ip_address(raw_ip)) if raw_ip else ""
    except ValueError:
        ip = ""
    raw_ua = "".join(
        ch for ch in (ua_value or "") if ch >= " " and ch != "\x7f"
    )
    ua = " ".join(raw_ua.split())[:UA_MAX_LENGTH]
    return ip, ua


def _trusted_networks(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for part in (raw or "").split(","):
        text = part.strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return networks


def trusted_client_ip(peer: str, forwarded: str | None, settings: Settings) -> str:
    """Use X-Forwarded-For only for a configured trusted proxy peer."""
    normalized_peer, _ = normalize_input(peer, "")
    if not settings.trust_proxy or not normalized_peer:
        return normalized_peer
    try:
        address = ipaddress.ip_address(normalized_peer)
    except ValueError:
        return normalized_peer
    if not any(address in network for network in _trusted_networks(settings.trusted_proxies)):
        return normalized_peer
    first = (forwarded or "").split(",")[0].strip()
    candidate, _ = normalize_input(first, "")
    return candidate or normalized_peer


def _component_hashes(ip_value: str, ua_value: str) -> tuple[str, str]:
    """Return SHA-256 hex digests of the IP and the UA, computed separately."""
    return (
        hashlib.sha256(ip_value.encode("utf-8")).hexdigest(),
        hashlib.sha256(ua_value.encode("utf-8")).hexdigest(),
    )


def visitor_id(ip_value: str, ua_value: str, salt_value: str) -> str:
    """Namespaced UUIDv5 over the daily salt and both component hashes.

    Each component is hashed separately with SHA-256; the daily salt and the
    two 64-character hexadecimal digests are joined into the UUIDv5 name.
    SHA-256 pre-hashing keeps the raw IP and user agent out of the UUID name,
    and the daily salt rotates the id every UTC day.  The UUID version and
    variant bits are produced by uuid5 itself, so no bit is overwritten after
    the fact and distinct inputs keep distinct 128-bit values.
    The raw IP and user agent live only in this call frame; neither is stored
    or logged.  The result is an opaque deterministic key, not a random UUID.
    """
    ip_value, ua_value = normalize_input(ip_value, ua_value)
    ip_hash, ua_hash = _component_hashes(ip_value, ua_value)
    return str(derive_visitor_id(salt_value, ip_hash, ua_hash))


def derive_visitor_id(salt: bytes | str, ip_hash: str, ua_hash: str) -> uuid.UUID:
    """Derive the opaque visitor id as a standard UUIDv5.

    The name is "<salt>:<ip_hash>:<ua_hash>" in the fixed VISITOR_NAMESPACE;
    uuid5 hashes it with SHA-1 and sets the RFC 4122 version (5) and variant
    bits itself.  Nothing overwrites those bits afterwards, so two inputs that
    share a long prefix still produce different ids and COUNT(DISTINCT
    visitor_id) cannot undercount visitors.

    The UUID is produced only here, so the collector, the tests and the
    offline verifier share one derivation; the event column, the aggregate
    COUNT(DISTINCT visitor_id) and the summary all compare the same 128 bits.
    """
    salt_text = salt.hex() if isinstance(salt, bytes) else salt
    return uuid.uuid5(VISITOR_NAMESPACE, f"{salt_text}:{ip_hash}:{ua_hash}")

def derive_daily_salt(day: date, key: bytes | None = None) -> str:
    """HKDF-SHA256(ikm=SALT_AT_REST_KEY, salt=..., info=YYYY-MM-DD).

    Every instance with the same deployment key derives the same salt for the
    same UTC day; no Redis read is required for correctness.
    """
    material = key if key is not None else require_salt_at_rest_key()
    epoch = get_settings().visitor_salt_epoch
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SALT_BYTES,
        salt=SALT_KDF_SALT,
        info=f"{epoch}:{day.isoformat()}".encode("ascii"),
    ).derive(material).hex()


class DeterministicSaltStore:
    """Per-day salt derived from the deployment key, independent of Redis."""

    def __init__(self, clock=None, key: bytes | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._key = key

    def server_now(self) -> datetime:
        return self._clock()

    def get_or_create(self, day: date | None = None) -> str:
        return derive_daily_salt(day or self.server_now().date(), self._key)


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
    """AES-256-GCM envelope for the plaintext salt before it reaches Redis.

    A key ring is used instead of a single key: the primary key encrypts new
    values, while a previous key can still decrypt during an override
    rotation.  The ``v1:<key-id>:`` header lets decryption pick the exact key
    and lets the store detect that a value should be re-wrapped.
    """

    def __init__(self, keys: Mapping[str, bytes], primary_key_id: str) -> None:
        for key in keys.values():
            if len(key) != 32:
                raise ConfigError("salt wrapping keys must decode to exactly 32 bytes")
        if primary_key_id not in keys:
            raise ConfigError("the primary salt key is missing from the key ring")
        self._keys = dict(keys)
        self.primary_key_id = primary_key_id

    @classmethod
    def from_single_key(
        cls,
        key: bytes,
        *,
        previous: Iterable[bytes] = (),
    ) -> "SaltCipher":
        """Build a ring from one primary key plus optional previous keys."""
        primary_id = salt_key_id(key)
        keys = {primary_id: key}
        for old_key in previous:
            keys.setdefault(salt_key_id(old_key), old_key)
        return cls(keys, primary_id)

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> "SaltCipher":
        """Build the production ring from the required environment keys."""
        primary_id, keys = resolve_salt_keys(settings)
        return cls(keys, primary_id)

    def _split(self, token: str) -> tuple[str, str]:
        text = _as_text(token)
        if not text.startswith(SALT_CIPHER_PREFIX):
            raise SaltStoreError("stored salt is not an encrypted envelope")
        key_id, separator, payload = text[len(SALT_CIPHER_PREFIX):].rpartition(":")
        if not separator or not key_id or not payload:
            raise SaltStoreError("stored salt envelope has no key id")
        return key_id, payload

    def envelope_key_id(self, token: str) -> str:
        key_id, _ = self._split(token)
        return key_id

    def encrypt(self, salt: str) -> str:
        nonce = os.urandom(SALT_NONCE_BYTES)
        sealed = AESGCM(self._keys[self.primary_key_id]).encrypt(
            nonce, salt.encode("utf-8"), SALT_CIPHER_AAD
        )
        token = base64.urlsafe_b64encode(nonce + sealed).decode("ascii")
        return f"{SALT_CIPHER_PREFIX}{self.primary_key_id}:{token}"

    def decrypt(self, token: str) -> str:
        key_id, payload = self._split(token)
        key = self._keys.get(key_id)
        if key is None:
            raise SaltStoreError("stored salt was wrapped with an unknown key id")
        try:
            raw = base64.urlsafe_b64decode(payload.encode("ascii"))
        except Exception as exc:
            raise SaltStoreError("stored salt envelope is malformed") from exc
        if len(raw) <= SALT_NONCE_BYTES:
            raise SaltStoreError("stored salt envelope is truncated")
        try:
            plain = AESGCM(key).decrypt(
                raw[:SALT_NONCE_BYTES], raw[SALT_NONCE_BYTES:], SALT_CIPHER_AAD
            )
        except (InvalidTag, ValueError) as exc:
            raise SaltStoreError(
                "stored salt cannot be decrypted with the configured salt key"
            ) from exc
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SaltStoreError("stored salt envelope is not UTF-8") from exc


class SaltStore(Protocol):
    def server_now(self) -> datetime: ...

    def get_or_create(self, day: date | None = None) -> str: ...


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

    def _ttl(self, day: date) -> int:
        # Keep the key one minute past midnight so a request at the boundary
        # cannot race the expiry and create a second salt for the same day.
        remaining = (_next_utc_midnight(day) - self.server_now()).total_seconds()
        return max(1, int(remaining + 60))

    def _ensure_ttl(self, key: str, day: date) -> None:
        desired = self._ttl(day)
        current = self._client.ttl(key)
        if current is None or current < 0 or current < desired:
            self._client.expire(key, desired)

    def get_or_create(self, day: date | None = None) -> str:
        # Redis TIME is authoritative; a caller-supplied date is only a hint.
        # The key is always scoped to the current UTC date, so a stale value
        # from a previous day is never read, even if it still exists.
        current_day = self.server_now().date()
        key = f"{SALT_KEY_PREFIX}{current_day.isoformat()}"
        try:
            existing = self._client.get(key)
            if existing:
                self._ensure_ttl(key, current_day)
                stored_text = _as_text(existing)
                try:
                    salt = self._cipher.decrypt(stored_text)
                except SaltStoreError:
                    # Rotation or corruption: never serve the old salt and
                    # never fall back to plaintext.  Replace the unusable
                    # envelope with a fresh ciphertext, then fail this call
                    # closed; the next request can use the new daily salt.
                    replacement = self._cipher.encrypt(secrets.token_hex(SALT_BYTES))
                    self._client.set(key, replacement, ex=self._ttl(current_day))
                    raise SaltStoreError(
                        "stored daily salt cannot be decrypted; regenerated salt and failed closed"
                    )
                if self._cipher.envelope_key_id(stored_text) != self._cipher.primary_key_id:
                    # A previous key is still in the ring: re-wrap in place.
                    self._client.set(
                        key, self._cipher.encrypt(salt), ex=self._ttl(current_day)
                    )
                return salt
            candidate = secrets.token_hex(SALT_BYTES)
            encrypted = self._cipher.encrypt(candidate)
            ttl = self._ttl(current_day)
            self._client.set(key, encrypted, nx=True, ex=ttl)
            stored = self._client.get(key)
            global SALT_REGENERATED_TOTAL
            SALT_REGENERATED_TOTAL += 1
            logger.warning(
                "daily salt was absent from Redis; generated a new one date=%s",
                current_day.isoformat(),
            )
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

    def get_or_create(self, day: date | None = None) -> str:
        current_day = self.server_now().date()
        key = f"{SALT_KEY_PREFIX}{current_day.isoformat()}"
        if key not in self._values:
            self._values[key] = secrets.token_hex(SALT_BYTES)
        return self._values[key]


class DailySaltStore:
    """The random Redis salt store; there is no implicit HKDF fallback.

    A missing client or cipher, a Redis outage or an undecryptable envelope all
    raise SaltStoreError.  The collector turns that into a 503, so a
    multi-instance deployment never silently switches to per-instance HKDF
    salts (which would make COUNT(DISTINCT visitor_id) incomparable).
    """

    def __init__(self, client=None, cipher: SaltCipher | None = None) -> None:
        self._client = client
        self._cipher = cipher

    def _redis(self) -> RedisSaltStore:
        if self._client is None or self._cipher is None:
            raise SaltStoreError("Redis salt store is not configured")
        return RedisSaltStore(self._client, self._cipher)

    def server_now(self) -> datetime:
        return self._redis().server_now()

    def get_or_create(self, day: date | None = None) -> str:
        return self._redis().get_or_create(day)


class DegradedSaltStore:
    """Explicit single-instance development mode (ALLOW_DEGRADED_SALT=1).

    The salt is derived with HKDF from SALT_AT_REST_KEY, so every process that
    shares the key derives the same daily salt without Redis; visitor
    continuity still breaks across a key rotation.  This mode is never selected
    implicitly and announces itself at startup and on construction.
    """

    def __init__(self, clock=None, key: bytes | None = None) -> None:
        self._store = DeterministicSaltStore(clock=clock, key=key)
        logger.warning(
            "[warn] degraded salt mode: ALLOW_DEGRADED_SALT=1 derives the daily "
            "salt with HKDF; multi-instance UV is not comparable"
        )

    def server_now(self) -> datetime:
        return self._store.server_now()

    def get_or_create(self, day: date | None = None) -> str:
        return self._store.get_or_create(day)


def get_salt_store() -> SaltStore:
    """Random Redis salt by default; HKDF only with ALLOW_DEGRADED_SALT=1."""
    settings = get_settings()
    if settings.allow_degraded_salt:
        return DegradedSaltStore()
    try:
        require_salt_at_rest_key(settings)
        url = settings.redis_url
        if url.startswith("fakeredis://"):
            import fakeredis

            client = fakeredis.FakeRedis(decode_responses=True)
        else:
            from redis import Redis

            client = Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=1.0,
                socket_timeout=1.0,
            )
        cipher = SaltCipher.from_settings(settings)
    except ConfigError as exc:
        raise SaltStoreError("salt key configuration is invalid") from exc
    except Exception:
        # No Redis client could be built: fail every request closed (503)
        # instead of deriving a salt that other instances would not share.
        return DailySaltStore()
    return DailySaltStore(client, cipher)

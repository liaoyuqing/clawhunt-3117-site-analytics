"""Runtime configuration.

Every value is read from the environment.  ``SALT_AT_REST_KEY`` is a
deployment secret: the AES-256-GCM key that wraps the daily visitor salt before
it reaches Redis.  It must be exactly 32 bytes (64 hex characters or base64), is
not the daily salt itself, and is deliberately separate from DATABASE_URL so a
database credential leak does not expose the Redis salt envelope.  The daily
salt remains runtime data generated per UTC day and stored only in Redis.
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache
from uuid import UUID

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigError(RuntimeError):
    """A deployment setting is missing or malformed."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_name: str = "site-analytics"
    app_env: str = "production"
    visitor_salt_epoch: str = "1"
    database_url: str = "postgresql+psycopg://postgres@localhost:5432/site_analytics"
    redis_url: str = "redis://localhost:6379/0"
    # Required: the AES-256-GCM key that envelope-encrypts the daily salts in
    # Redis.  Empty is only the default for pydantic; create_app() refuses to
    # start without it, and scripts/verify_offline.py refuses to run.
    salt_at_rest_key: str = ""
    # Optional previous key, accepted only during a rotation window.
    salt_at_rest_key_previous: str = ""
    # S2-IAM adapter: ``stub`` uses the documented debug headers; ``remote``
    # is a deliberate 501 until the real introspection call is wired in.
    iam_mode: str = "stub"
    site_default_org: UUID = UUID(int=0)
    site_default_id: UUID = UUID("00000000-0000-0000-0000-000000000001")
    registered_site_ids: str = ""
    allowed_origins: str = ""
    allow_missing_origin: bool = False
    # Single-instance development escape hatch: only when the deployment sets
    # ALLOW_DEGRADED_SALT=1 may the collector derive the daily salt with HKDF
    # instead of Redis.  It is
    # deliberately opt-in because HKDF salts are equal on every instance but
    # cannot preserve visitor continuity across a restart or a key rotation.
    allow_degraded_salt: bool = False
    # Only trust X-Forwarded-For when the direct peer is in TRUSTED_PROXIES.
    trust_proxy: bool = False
    trusted_proxies: str = ""
    # APScheduler daily aggregate job; false for tests/operator-managed runs.
    aggregation_enabled: bool = True
    analytics_retention_days: int = Field(default=180, ge=1, le=3650)

    collect_max_batch: int = Field(default=20, ge=1, le=100)
    collect_max_body_bytes: int = Field(default=32768, ge=1024)
    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def decode_master_key(value: str, name: str = "SALT_AT_REST_KEY") -> bytes:
    """Accept a configured 32-byte key as 64 hex characters or urlsafe base64."""
    text = (value or "").strip()
    if len(text) == 64:
        try:
            key = bytes.fromhex(text)
        except ValueError:
            key = b""
        if len(key) == 32:
            return key
    try:
        padded = text + "=" * (-len(text) % 4)
        key = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        key = b""
    if len(key) != 32:
        raise ConfigError(
            f"{name} must be exactly 32 bytes (64 hex characters or base64)"
        )
    return key


def salt_key_id(key: bytes) -> str:
    """A short, non-secret identifier written into each envelope header."""
    return hashlib.sha256(key).hexdigest()[:8]


def require_salt_at_rest_key(settings: Settings | None = None) -> bytes:
    """Return the required wrapping key, or fail with an actionable error."""
    settings = settings or get_settings()
    raw = (settings.salt_at_rest_key or "").strip()
    if not raw:
        raise ConfigError(
            "SALT_AT_REST_KEY is required: set a 32-byte key (64 hex characters "
            "or base64) in the environment; generate one with "
            "`python scripts/gen_salt_key.py --dotenv`"
        )
    return decode_master_key(raw, "SALT_AT_REST_KEY")


def resolve_salt_keys(settings: Settings | None = None) -> tuple[str, dict[str, bytes]]:
    """Return (primary key id, key ring) for the required environment keys.

    The primary key is ``SALT_AT_REST_KEY``.  ``SALT_AT_REST_KEY_PREVIOUS`` is
    optional and read-only: it is added to the ring so an old envelope can be
    decrypted once and immediately re-wrapped with the primary key.
    """
    settings = settings or get_settings()
    primary = require_salt_at_rest_key(settings)
    primary_id = salt_key_id(primary)
    keys: dict[str, bytes] = {primary_id: primary}
    previous = (settings.salt_at_rest_key_previous or "").strip()
    if previous:
        old_key = decode_master_key(previous, "SALT_AT_REST_KEY_PREVIOUS")
        keys.setdefault(salt_key_id(old_key), old_key)
    return primary_id, keys

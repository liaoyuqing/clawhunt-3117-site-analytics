"""Runtime configuration.

Every value is read from the environment.  There is no required secret for
encrypting the daily salt: the wrapping key is derived from the already
required DATABASE_URL.  SALT_AT_REST_KEY is an optional override for
deployments that want to keep the Redis key material separate from the
database credential.  The salt itself is runtime data kept in Redis.
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

SALT_KEY_KDF_SALT = b"site-analytics/salt-at-rest"
SALT_KEY_KDF_INFO = b"v1"


class ConfigError(RuntimeError):
    """A deployment setting is malformed."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_name: str = "site-analytics"
    database_url: str = "postgresql+psycopg://postgres@localhost:5432/site_analytics"
    redis_url: str = "redis://localhost:6379/0"
    # Optional override for the key that envelope-encrypts daily salts in
    # Redis.  It is not a salt and is never a fallback salt.  When empty, the
    # key is derived from DATABASE_URL; when set it must be exactly 32 bytes.
    salt_at_rest_key: str = ""
    # Optional previous override, accepted only while rotating an override.
    salt_at_rest_key_previous: str = ""
    site_default_id: UUID = UUID("00000000-0000-0000-0000-000000000001")
    registered_site_ids: str = ""
    allowed_origins: str = ""
    allow_missing_origin: bool = False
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


def derive_salt_key(database_url: str) -> bytes:
    """Derive the default wrapping key from the already required DATABASE_URL.

    No new secret is introduced: the input keying material is the existing
    deployment credential, separated with HKDF-SHA256 so the derived key is
    not the database password itself.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT_KEY_KDF_SALT,
        info=SALT_KEY_KDF_INFO,
    ).derive((database_url or "").encode("utf-8"))


def salt_key_id(source: str, key: bytes) -> str:
    """A short, non-secret identifier written into each envelope header."""
    return f"{source}:{hashlib.sha256(key).hexdigest()[:8]}"


def resolve_salt_keys(settings: Settings | None = None) -> tuple[str, dict[str, bytes]]:
    """Return (primary key id, key ring) without requiring a new secret.

    The default key is derived from DATABASE_URL and is identified as
    ``db:<8 hex>``.  A configured SALT_AT_REST_KEY overrides it and is
    identified as ``env:<8 hex>``; SALT_AT_REST_KEY_PREVIOUS adds the old
    override for the read-rewrap migration window.  A configured malformed
    override is an error; an absent override is normal.
    """
    settings = settings or get_settings()
    override = (settings.salt_at_rest_key or "").strip()
    if override:
        primary = decode_master_key(override, "SALT_AT_REST_KEY")
        primary_id = salt_key_id("env", primary)
    else:
        primary = derive_salt_key(settings.database_url)
        primary_id = salt_key_id("db", primary)
    keys: dict[str, bytes] = {primary_id: primary}
    previous = (settings.salt_at_rest_key_previous or "").strip()
    if previous:
        old_key = decode_master_key(previous, "SALT_AT_REST_KEY_PREVIOUS")
        keys.setdefault(salt_key_id("env", old_key), old_key)
    return primary_id, keys

"""Runtime configuration.

Every value is read from the environment.  There is no credential or salt in
this module; the daily salt is runtime data kept in Redis.
"""
from __future__ import annotations

import base64
from functools import lru_cache
from uuid import UUID

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigError(RuntimeError):
    """A required deployment setting is missing or malformed."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_name: str = "site-analytics"
    database_url: str = "postgresql+psycopg://postgres@localhost:5432/site_analytics"
    redis_url: str = "redis://localhost:6379/0"
    # Static master key that envelope-encrypts the daily salts held in Redis.
    # It is not a salt and must never be used as a fallback salt.
    salt_at_rest_key: str = ""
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


def decode_master_key(value: str) -> bytes:
    """Accept a 32-byte key as 64 hex characters or as urlsafe base64."""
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
            "SALT_AT_REST_KEY must be exactly 32 bytes (64 hex characters or base64)"
        )
    return key


def require_salt_at_rest_key() -> bytes:
    """Refuse to start without the key that wraps salts stored in Redis."""
    raw = get_settings().salt_at_rest_key
    if not (raw or "").strip():
        raise ConfigError(
            "SALT_AT_REST_KEY is required: it envelope-encrypts the daily visitor salts "
            "stored in Redis"
        )
    return decode_master_key(raw)
"""Runtime configuration.

Every value is read from the environment.  There is no credential or salt in
this module; production injects them through the deployment environment.
"""
from __future__ import annotations

from functools import lru_cache
from uuid import UUID

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigError(RuntimeError):
    """A required deployment setting is missing."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_name: str = "site-analytics"
    database_url: str = "postgresql+psycopg://postgres@localhost:5432/site_analytics"
    visitor_salt_secret: str = ""
    site_default_id: UUID = UUID("00000000-0000-0000-0000-000000000001")
    registered_site_ids: str = ""
    allowed_origins: str = ""
    allow_missing_origin: bool = False
    analytics_retention_days: int = Field(default=180, ge=1, le=3650)

    collect_max_batch: int = Field(default=20, ge=1, le=100)
    collect_max_body_bytes: int = Field(default=32768, ge=1024)
    log_level: str = "INFO"

    def require_visitor_salt_secret(self) -> str:
        """Return the env-only root secret, or fail at startup."""
        value = self.visitor_salt_secret.strip()
        if not value:
            raise ConfigError("VISITOR_SALT_SECRET is required")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
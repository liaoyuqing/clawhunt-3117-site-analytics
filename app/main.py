"""FastAPI application factory entry point."""
from __future__ import annotations

import logging

from fastapi import FastAPI

from app.api import collect, summary
from app.config import ConfigError, get_settings, require_salt_at_rest_key
from app.logging_redaction import install_log_redaction

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    # Fail fast and actionably: the salt envelope key is a required secret and
    # is deliberately separate from DATABASE_URL.  A missing or malformed key
    # aborts startup instead of silently storing the daily salt unprotected.
    try:
        require_salt_at_rest_key()
    except ConfigError as exc:
        raise ConfigError(f"application startup aborted: {exc}") from exc
    install_log_redaction()
    if get_settings().allow_missing_origin:
        logger.warning(
            "CSRF protection relaxed: ALLOW_MISSING_ORIGIN=true accepts "
            "requests without Origin/Referer; local development only"
        )
    app = FastAPI(title="Site analytics (self-hosted)", version="0.1.0")
    app.include_router(collect.router)
    app.include_router(summary.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()

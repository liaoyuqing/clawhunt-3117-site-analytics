"""FastAPI application factory entry point."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import aggregate, collect, summary
from app.config import ConfigError, get_settings, require_salt_at_rest_key
from app.logging_redaction import install_log_redaction
from app.scheduler import build_scheduler

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    scheduler = build_scheduler()
    if scheduler.get_jobs():
        scheduler.start()
    try:
        yield
    finally:
        if scheduler.running:
            scheduler.shutdown(wait=False)


def create_app() -> FastAPI:
    # Fail fast and actionably: the salt envelope key is a required secret and
    # is deliberately separate from DATABASE_URL.  A missing or malformed key
    # aborts startup instead of silently storing the daily salt unprotected.
    try:
        require_salt_at_rest_key()
    except ConfigError as exc:
        raise ConfigError(f"application startup aborted: {exc}") from exc
    install_log_redaction()
    if get_settings().allow_degraded_salt:
        logger.warning(
            "[warn] degraded salt mode: ALLOW_DEGRADED_SALT=1 derives the daily "
            "salt with HKDF; multi-instance UV is not comparable"
        )
    if get_settings().allow_missing_origin and get_settings().app_env not in {"test", "dev"}:
        logger.warning(
            "ALLOW_MISSING_ORIGIN=true ignored because APP_ENV=%s; "
            "the origin guard cannot be disabled outside test/dev",
            get_settings().app_env,
        )
    app = FastAPI(
        title="Site analytics (self-hosted)",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.include_router(collect.router)
    app.include_router(summary.router)
    app.include_router(aggregate.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()

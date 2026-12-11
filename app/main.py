"""FastAPI application factory entry point."""
from __future__ import annotations

from fastapi import FastAPI

from app.api import collect, summary
from app.logging_redaction import install_log_redaction


def create_app() -> FastAPI:
    # No startup secret is required: the salt wrapping key is derived from
    # DATABASE_URL unless the optional SALT_AT_REST_KEY override is set.
    install_log_redaction()
    app = FastAPI(title="Site analytics (self-hosted)", version="0.1.0")
    app.include_router(collect.router)
    app.include_router(summary.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()

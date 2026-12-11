"""FastAPI application factory entry point."""
from __future__ import annotations

from fastapi import FastAPI

from app.api import collect, summary
from app.config import get_settings
from app.logging_redaction import install_log_redaction


def create_app() -> FastAPI:
    # A missing root salt secret must stop the process here, not at first intake.
    get_settings().require_visitor_salt_secret()
    install_log_redaction()
    app = FastAPI(title="Site analytics (self-hosted)", version="0.1.0")
    app.include_router(collect.router)
    app.include_router(summary.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
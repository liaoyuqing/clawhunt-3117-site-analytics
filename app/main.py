"""FastAPI application factory entry point."""
from __future__ import annotations

from fastapi import FastAPI

from app.api import collect, summary


def create_app() -> FastAPI:
    app = FastAPI(title="Site analytics (self-hosted)", version="0.1.0")
    app.include_router(collect.router)
    app.include_router(summary.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()

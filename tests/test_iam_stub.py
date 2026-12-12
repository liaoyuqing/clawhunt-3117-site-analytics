"""S2-IAM dependency stub: default local context and explicit 501 mode."""
from __future__ import annotations

from uuid import UUID
import uuid
from pathlib import Path

from sqlalchemy import text
from starlette.requests import Request

from app.config import get_settings
from app.deps.iam_stub import resolve_context
from support import ORIGIN, SITE_A

ZERO = UUID(int=0)


def _request(headers: dict[str, str] | None = None) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/site/collect",
            "headers": [
                (key.lower().encode("latin-1"), value.encode("latin-1"))
                for key, value in (headers or {}).items()
            ],
        }
    )


def test_iam_stub_is_used_by_default():
    from app.config import Settings

    settings = Settings(
        iam_mode="stub",
        site_default_id=SITE_A,
        registered_site_ids="",
    )
    context = resolve_context(_request(), settings)
    assert context.site_id == SITE_A
    assert context.org_id == ZERO
    assert context.agent_id is None


def test_stub_ignores_client_identity_headers():
    from app.config import Settings

    settings = Settings(iam_mode="stub", site_default_id=SITE_A)
    headers = {"X-" + "Debug-Site-Id": str(UUID(int=9)), "X-Site-Id": str(UUID(int=9))}
    context = resolve_context(_request(headers), settings)
    assert context.site_id == SITE_A
    assert context.org_id == ZERO
    assert context.agent_id is None


def test_stub_has_no_debug_header_code_path():
    source = (Path(__file__).resolve().parents[1] / "app" / "deps" / "iam_stub.py").read_text(
        encoding="utf-8"
    )
    assert ("X-" + "Debug") not in source
    assert "X-Site-Id" not in source


def test_iam_remote_mode_returns_501(client, engine, monkeypatch):
    def count() -> int:
        with engine.connect() as conn:
            return conn.execute(
                text("SELECT count(*) FROM site_analytics_event")
            ).scalar_one()

    before = count()
    monkeypatch.setenv("IAM_MODE", "remote")
    get_settings.cache_clear()
    try:
        response = client.post(
            "/api/site/collect",
            headers=ORIGIN,
            json={"event": "page_view"},
        )
        assert response.status_code == 501
        assert count() == before
    finally:
        monkeypatch.delenv("IAM_MODE", raising=False)
        get_settings.cache_clear()


def test_collect_uses_stub_default_context(client, engine):
    response = client.post(
        "/api/site/collect",
        headers=ORIGIN,
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT site_id, org_id, created_by, visitor_id "
            "FROM site_analytics_event"
        )).one()
    assert row.site_id == get_settings().site_default_id
    assert row.org_id == ZERO
    assert row.created_by is None
    assert len(str(row.visitor_id)) == 36
    assert uuid.UUID(str(row.visitor_id))

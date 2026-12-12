"""Origin and fetch-metadata guarding; the collector never issues a cookie."""
from __future__ import annotations

import logging

from sqlalchemy import text

from support import ORIGIN


def _count(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(text("SELECT count(*) FROM site_analytics_event")).scalar_one()


def test_beacon_like_request_with_fetch_metadata_is_accepted(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors"},
    )
    assert response.status_code == 204
    assert _count(engine) == before + 1


def test_same_origin_header_is_accepted(client, engine):
    before = _count(engine)
    response = client.post("/api/site/collect", json={"event": "page_view"}, headers=ORIGIN)
    assert response.status_code == 204
    assert _count(engine) == before + 1


def test_cross_origin_and_subdomain_are_rejected(client, engine):
    before = _count(engine)
    for origin in (
        "https://evil.example",
        "https://evil.site.example.com",
        "https://site.example.com.evil.test",
    ):
        response = client.post(
            "/api/site/collect",
            json={"event": "page_view"},
            headers={"Origin": origin},
        )
        assert response.status_code == 403, origin
    assert _count(engine) == before


def test_missing_origin_and_no_fetch_metadata_is_rejected(client, engine):
    before = _count(engine)
    response = client.post("/api/site/collect", json={"event": "page_view"})
    assert response.status_code == 403
    assert _count(engine) == before


def test_cross_site_fetch_metadata_is_rejected(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors"},
    )
    assert response.status_code == 403
    assert _count(engine) == before


def test_cookie_and_token_do_not_replace_the_origin_guard(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={
            "Cookie": "site_csrf=" + "a" * 64,
            "X-CSRF-Token": "a" * 64,
        },
    )
    assert response.status_code == 403
    assert _count(engine) == before


def test_text_plain_fetch_body_is_accepted(client, engine):
    before = _count(engine)
    import json as jsonlib

    response = client.post(
        "/api/site/collect",
        data=jsonlib.dumps({"event": "page_view"}),
        headers={**ORIGIN, "Content-Type": "text/plain"},
    )
    assert response.status_code == 204
    assert _count(engine) == before + 1


def test_degraded_salt_mode_serves_events_when_enabled(client, engine, monkeypatch, caplog):
    from app.config import get_settings
    from app.main import app as fastapi_app
    from app.services.visitor import get_salt_store

    fastapi_app.dependency_overrides.pop(get_salt_store, None)
    monkeypatch.setenv("ALLOW_DEGRADED_SALT", "1")
    get_settings.cache_clear()
    try:
        with caplog.at_level(logging.WARNING, logger="app.services.visitor"):
            response = client.post(
                "/api/site/collect", headers=ORIGIN, json={"event": "page_view"}
            )
        assert response.status_code == 204
        assert "degraded salt mode" in caplog.text
    finally:
        monkeypatch.delenv("ALLOW_DEGRADED_SALT", raising=False)
        get_settings.cache_clear()

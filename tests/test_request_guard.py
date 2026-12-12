"""Site registration and origin allowlist guards for the public collector."""
from __future__ import annotations

import logging

from uuid import UUID

from sqlalchemy import text

from app.config import Settings, get_settings
from app.main import create_app
from app.services.request_guard import (
    UnregisteredSite,
    normalize_origin,
    origin_is_allowed,
    registered_sites,
    request_origin,
    request_site_id,
)
from support import ORIGIN, SITE_A, SITE_B

UNKNOWN = UUID("99999999-9999-4999-8999-999999999999")


def _count(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(text("SELECT count(*) FROM site_analytics_event")).scalar_one()


def _site_of_last_row(engine) -> UUID:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT site_id FROM site_analytics_event ORDER BY occurred_at DESC LIMIT 1")
        ).scalar_one()


def test_default_and_configured_sites_are_registered():
    settings = get_settings()
    assert SITE_A in registered_sites(settings)
    assert SITE_B in registered_sites(settings)
    assert request_site_id(None, settings) == settings.site_default_id
    assert request_site_id(str(SITE_A), settings) == SITE_A


def test_unregistered_and_malformed_sites_are_refused():
    settings = get_settings()
    for value in (str(UNKNOWN), "not-a-uuid"):
        try:
            request_site_id(value, settings)
        except UnregisteredSite:
            continue
        raise AssertionError(f"{value} should have been refused")


def test_origin_is_reduced_from_header_or_referer():
    assert request_origin(None, None) is None
    assert request_origin("https://site.example.com", None) == "https://site.example.com"
    assert request_origin(None, "https://site.example.com/join?a=1") == "https://site.example.com"
    assert request_origin("null", None) == "null"
    assert normalize_origin("https://SITE.example.com:443") == "https://site.example.com"


def test_origin_allowlist_defaults_to_deny():
    settings = Settings(registered_site_ids="", allowed_origins="")
    assert origin_is_allowed(None, settings) is False
    assert origin_is_allowed("https://site.example.com", settings) is False
    assert origin_is_allowed("https://evil.example.com", get_settings()) is False
    assert origin_is_allowed("https://site.example.com", get_settings()) is True
    opted_out = Settings(
        registered_site_ids="", allowed_origins="",
        allow_missing_origin=True, app_env="test",
    )
    assert origin_is_allowed(None, opted_out) is True


def test_arbitrary_site_header_is_ignored(client, engine):
    response = client.post(
        "/api/site/collect",
        headers={**ORIGIN, "X-Site-Id": str(UNKNOWN)},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert _site_of_last_row(engine) == get_settings().site_default_id


def test_malformed_site_header_is_ignored(client, engine):
    response = client.post(
        "/api/site/collect",
        headers={**ORIGIN, "X-Site-Id": "not-a-uuid"},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert _site_of_last_row(engine) == get_settings().site_default_id


def test_registered_site_header_is_also_ignored(client, engine):
    response = client.post(
        "/api/site/collect",
        headers={**ORIGIN, "X-Site-Id": str(SITE_B)},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert _site_of_last_row(engine) == get_settings().site_default_id


def test_unlisted_origin_is_rejected_and_not_stored(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        headers={"Origin": "https://evil.example.com"},
        json={"event": "page_view"},
    )
    assert response.status_code == 403
    assert _count(engine) == before


def test_listed_origin_and_referer_are_accepted(client, engine):
    response = client.post(
        "/api/site/collect",
        headers={"Origin": "https://site.example.com"},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    response = client.post(
        "/api/site/collect",
        headers={"Referer": "https://site.example.com/join?x=1"},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert _count(engine) == 2


def test_missing_origin_is_rejected_by_default(client, engine):
    before = _count(engine)
    response = client.post("/api/site/collect", json={"event": "page_view"})
    assert response.status_code == 403
    assert _count(engine) == before


def test_missing_origin_allowed_only_when_flag_true(client, engine, monkeypatch):
    monkeypatch.setattr(get_settings(), "allow_missing_origin", True)
    monkeypatch.setattr(get_settings(), "app_env", "test")
    response = client.post("/api/site/collect", json={"event": "page_view"})
    assert response.status_code == 204
    assert _count(engine) == 1


def test_missing_origin_flag_is_ignored_in_production(client, engine, monkeypatch):
    monkeypatch.setattr(get_settings(), "allow_missing_origin", True)
    monkeypatch.setattr(get_settings(), "app_env", "production")
    before = _count(engine)
    response = client.post("/api/site/collect", json={"event": "page_view"})
    assert response.status_code == 403
    assert _count(engine) == before


def test_allow_missing_origin_flag_is_not_default():
    assert Settings().allow_missing_origin is False


def test_allow_missing_origin_warns_at_startup(monkeypatch, caplog):
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN", "true")
    get_settings.cache_clear()
    try:
        with caplog.at_level(logging.WARNING, logger="app.main"):
            create_app()
        assert "ALLOW_MISSING_ORIGIN=true ignored" in caplog.text
    finally:
        monkeypatch.delenv("ALLOW_MISSING_ORIGIN", raising=False)
        get_settings.cache_clear()


def test_privacy_signal_wins_over_origin_guard(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        headers={"DNT": "1", "Origin": "https://evil.example.com"},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert _count(engine) == before

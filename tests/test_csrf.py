"""CSRF fallback for fetch/beacon requests without Origin."""
from __future__ import annotations

import json
import secrets

from sqlalchemy import text

from support import ORIGIN


def _count(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(text("SELECT count(*) FROM site_analytics_event")).scalar_one()


def test_beacon_like_request_with_security_headers_is_accepted(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors"},
    )
    assert response.status_code == 204
    assert _count(engine) == before + 1


def test_same_origin_fetch_with_csrf_token_is_accepted(client, engine):
    before = _count(engine)
    token = secrets.token_hex(32)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={"X-CSRF-Token": token, "Cookie": "site_csrf=" + token},
    )
    assert response.status_code == 204
    assert _count(engine) == before + 1


def test_csrf_token_mismatch_is_rejected(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view"},
        headers={"X-CSRF-Token": "a" * 64, "Cookie": "site_csrf=" + "b" * 64},
    )
    assert response.status_code == 403
    assert _count(engine) == before


def test_missing_origin_and_no_fetch_metadata_is_rejected(client, engine):
    before = _count(engine)
    response = client.post("/api/site/collect", json={"event": "page_view"})
    assert response.status_code == 403
    assert _count(engine) == before


def test_text_plain_fetch_body_is_accepted(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        data=json.dumps({"event": "page_view"}),
        headers={**ORIGIN, "Content-Type": "text/plain"},
    )
    assert response.status_code == 204
    assert _count(engine) == before + 1

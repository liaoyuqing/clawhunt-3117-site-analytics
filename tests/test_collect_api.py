"""AC3: whitelist enforcement, sanitisation and the server-side privacy switch."""
from __future__ import annotations

import pytest
from sqlalchemy import text
import uuid

from app.services.visitor import InMemorySaltStore, SaltStoreError
from support import ORIGIN



def _count(engine) -> int:
    with engine.connect() as conn:
        return conn.execute(text("SELECT count(*) FROM site_analytics_event")).scalar_one()


def _row(engine):
    with engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT event_name, path, referrer_domain, utm, device_type, visitor_id, "
                "step, field_name, props FROM site_analytics_event"
            )
        ).one()


def test_whitelisted_event_is_stored_and_sanitised(client, engine):
    response = client.post(
        "/api/site/collect",
        json={
            "event": "page_view",
            "path": "/join?phone=13800000000#top",
            "referrer": "https://site.example.com/a?b=1",
            "utm": {"source": "news", "bogus": "drop-me"},
            "device": "mobile",
        },
        headers=ORIGIN,
    )
    assert response.status_code == 204
    row = _row(engine)
    assert row.event_name == "page_view"
    assert row.path == "/join"
    assert row.referrer_domain == "site.example.com"
    assert row.utm == {"source": "news"}
    assert row.device_type == "mobile"
    assert len(str(row.visitor_id)) == 36
    assert uuid.UUID(str(row.visitor_id))
    assert "?" not in str(row.referrer_domain)


def test_unlisted_referrer_is_dropped_but_event_is_kept(client, engine):
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view", "referrer": "https://news.example.com/a?b=1"},
        headers=ORIGIN,
    )
    assert response.status_code == 204
    row = _row(engine)
    assert row.referrer_domain is None


def test_non_whitelisted_event_is_not_stored(client, engine):
    before = _count(engine)
    for payload in (
        {"event": "purchase", "props": {"amount": 1}},
        {"event": "visit_step", "props": {"step": "9"}},
        {"event": "join_step", "props": {"step": "4"}},
    ):
        response = client.post("/api/site/collect", json=payload, headers=ORIGIN)
        assert response.status_code == 400
    assert _count(engine) == before


def test_form_error_keeps_field_name_and_drops_value(client, engine):
    response = client.post(
        "/api/site/collect",
        json={
            "event": "form_error",
            "props": {"field": "phone"},
        },
        headers=ORIGIN,
    )
    assert response.status_code == 204
    row = _row(engine)
    assert row.event_name == "form_error"
    assert row.field_name == "phone"
    assert row.props == {"field_name": "phone"}
    assert "13800000000" not in str(row.props)


def test_form_error_with_unknown_field_is_dropped(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "form_error", "props": {"field": "not-a-form-field", "value": "x"}},
        headers=ORIGIN,
    )
    assert response.status_code == 422
    assert _count(engine) == before


def test_form_error_with_extra_props_key_is_rejected(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "form_error", "props": {"field": "phone", "password": "secret"}},
        headers=ORIGIN,
    )
    assert response.status_code == 422
    assert _count(engine) == before


def test_props_rejected_for_non_form_error_events(client, engine):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view", "props": {"page_title": "Home"}},
        headers=ORIGIN,
    )
    assert response.status_code == 422
    assert _count(engine) == before


@pytest.mark.parametrize(
    ("header", "value"),
    (("Sec-GPC", "1"), ("sec-gpc", " TRUE "), ("DNT", "true"), ("dnt", " 1 ")),
)
def test_server_side_privacy_signal_discards_without_storing(client, engine, header, value):
    before = _count(engine)
    response = client.post(
        "/api/site/collect",
        headers={**ORIGIN, header: value},
        json={"event": "page_view"},
    )
    assert response.status_code == 204
    assert response.headers["X-Analytics-Skipped"] == "privacy"
    assert _count(engine) == before


def test_batch_is_capped_at_twenty(client, engine):
    payload = [{"event": "page_view"} for _ in range(25)]
    response = client.post("/api/site/collect", json=payload, headers=ORIGIN)
    assert response.status_code == 204
    assert _count(engine) == 20


def test_same_visitor_hash_within_one_day(client, engine):
    client.post("/api/site/collect", json={"event": "page_view"}, headers=ORIGIN)
    client.post("/api/site/collect", json={"event": "page_view"}, headers=ORIGIN)
    with engine.connect() as conn:
        visitors = conn.execute(
            text("SELECT DISTINCT visitor_id FROM site_analytics_event")
        ).scalars().all()
    assert len(visitors) == 1
    assert len(str(visitors[0])) == 36

def test_redis_salt_failure_returns_503_without_storing(client, engine, monkeypatch):
    before = _count(engine)

    def fail(self, day):
        raise SaltStoreError("redis unavailable")

    monkeypatch.setattr(InMemorySaltStore, "get_or_create", fail)
    response = client.post(
        "/api/site/collect", headers=ORIGIN, json={"event": "page_view"}
    )
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"
    assert response.json()["detail"]["code"] == "salt_unavailable"
    assert "Redis" in response.json()["detail"]["message"]
    assert _count(engine) == before

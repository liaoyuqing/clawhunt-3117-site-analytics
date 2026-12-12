"""AC3: the path column keeps only a pathname, never a query-string secret."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from app.models import SiteAnalyticsEvent
from app.services.events import (
    PathError,
    normalize_event,
    sanitize_path,
    validate_whitelisted_event,
)
from support import ORIGIN

SITE = uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/a?token=SECRET", "/a"),
        ("/b?x=1&y=2#frag", "/b"),
        ("/c#frag", "/c"),
        ("/d", "/d"),
        ("?", "/"),
        ("?token=SECRET", "/"),
        ("#frag", "/"),
        ("/p%2Fq?token=SECRET", "/p%2Fq"),
        ("/a//b?x=1", "/a/b"),
    ],
)
def test_path_keeps_only_the_pathname(raw, expected):
    cleaned = sanitize_path(raw)
    assert cleaned == expected
    assert "SECRET" not in cleaned


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "relative/path",
        "https://evil.example/a?x=1",
        "/x\x00y",
        "/x\x1fy",
        "/x\x7fy",
        "/a/../b",
        "/a/./b",
        None,
    ],
)
def test_invalid_paths_are_rejected(raw):
    assert sanitize_path(raw) is None


def test_path_is_capped_at_512_characters():
    cleaned = sanitize_path("/" + "a" * 900 + "?token=SECRET")
    assert cleaned is not None
    assert len(cleaned) == 512
    assert cleaned.startswith("/")


def test_validation_rejects_a_relative_path_before_the_origin_guard():
    with pytest.raises(PathError):
        validate_whitelisted_event({"event": "page_view", "path": "relative/path"})
    assert validate_whitelisted_event({"event": "page_view"}) is not None
    assert (
        validate_whitelisted_event({"event": "page_view", "path": "/ok?token=SECRET"})
        is not None
    )


def test_empty_path_is_rejected_but_a_query_only_value_names_the_root():
    with pytest.raises(PathError):
        validate_whitelisted_event({"event": "page_view", "path": ""})
    assert validate_whitelisted_event({"event": "page_view", "path": "?token=SECRET"}) is not None


def test_normalised_row_never_contains_the_query_string():
    row = normalize_event(
        {"event": "page_view", "path": "/join?token=SECRET&phone=13800000000#top"},
        site_id=SITE,
        org_id=None,
        visitor=str(uuid.uuid4()),
        occurred_at=datetime(2026, 12, 12, tzinfo=timezone.utc),
    )
    assert isinstance(row, SiteAnalyticsEvent)
    assert row.path == "/join"
    assert "SECRET" not in row.path and "phone" not in row.path


def test_collector_never_stores_a_query_string_secret(client, engine):
    response = client.post(
        "/api/site/collect",
        json={"event": "page_view", "path": "/join?token=SECRET&phone=13800000000#top"},
        headers=ORIGIN,
    )
    assert response.status_code == 204
    with engine.connect() as conn:
        row = conn.execute(text("SELECT path FROM site_analytics_event")).one()
        assert row.path == "/join"
        hits = conn.execute(
            text(
                "SELECT count(*) FROM site_analytics_event "
                "WHERE path LIKE '%SECRET%' OR referrer_domain LIKE '%SECRET%' "
                "OR props::text LIKE '%SECRET%' OR utm::text LIKE '%SECRET%'"
            )
        ).scalar_one()
    assert hits == 0

"""Referrer host normalisation and utm sanitisation, offline."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from app.services.events import clean_utm, normalize_event, referrer_domain

SITE = UUID("11111111-1111-4111-8111-111111111111")
AT = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def test_referrer_keeps_only_the_hostname():
    assert referrer_domain("https://news.example.com/a?b=1#c") == "news.example.com"
    assert referrer_domain("http://news.example.com:8443/a") == "news.example.com"
    assert referrer_domain("https://user:pw@news.example.com/a") == "news.example.com"
    assert referrer_domain("news.example.com/a?b=1") == "news.example.com"
    assert referrer_domain("//news.example.com:443/a") == "news.example.com"


def test_invalid_ip_or_non_http_referrers_are_dropped():
    for raw in (
        "",
        "javascript:alert(1)",
        "ftp://news.example.com/a",
        "http://192.0.2.5/a",
        "not a domain",
        "https://bad_host.example.com/a",
        "https://news.example.com/a\x00b",
    ):
        assert referrer_domain(raw) is None, raw


def test_referrer_outside_the_site_allowlist_is_dropped():
    allowed = frozenset({"site.example.com"})
    assert referrer_domain("https://site.example.com/a", allowed) == "site.example.com"
    assert referrer_domain("https://news.example.com/a", allowed) is None


def test_utm_keeps_allowlisted_keys_and_truncates_the_value():
    assert clean_utm({
        "utm_source": "a" * 90,
        "utm_medium": "cpc",
        "utm_campaign": "launch-1",
    }) == {"source": "a" * 64, "medium": "cpc", "campaign": "launch-1"}
    assert clean_utm({"unknown": "x", "utm_term": "ok_1.2"}) == {"term": "ok_1.2"}


def test_utm_rejects_control_characters_and_unsafe_symbols():
    assert clean_utm({"utm_source": "bad\x00value"}) == {}
    assert clean_utm({"utm_source": "<script>"}) == {}
    assert clean_utm({"utm_source": "has space"}) == {}


def test_normalize_event_counts_dropped_referrer_and_utm():
    dropped: dict[str, int] = {}
    row = normalize_event(
        {
            "event": "page_view",
            "referrer": "https://evil.example.com/a?token=1",
            "utm": {"utm_source": "bad value"},
        },
        site_id=SITE,
        org_id=None,
        visitor="a" * 32,
        occurred_at=AT,
        allowed_domains=frozenset({"site.example.com"}),
        dropped=dropped,
    )
    assert row is not None
    assert row.referrer_domain is None
    assert row.utm == {}
    assert dropped == {"referrer": 1, "utm": 1}


def test_normalize_event_never_persists_the_raw_referrer_string():
    row = normalize_event(
        {"event": "page_view", "referrer": "https://site.example.com/a?token=secret"},
        site_id=SITE,
        org_id=None,
        visitor="b" * 32,
        occurred_at=AT,
        allowed_domains=frozenset({"site.example.com"}),
    )
    assert row is not None
    assert row.referrer_domain == "site.example.com"
    assert "token" not in str(row.referrer_domain)
    assert "?" not in str(row.referrer_domain)

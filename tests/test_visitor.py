"""Anonymous visitor hash, daily salt rotation and the UTC day boundary."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from app.services.visitor import InMemorySaltStore, _ttl_until_next_day, mask, visitor_id


def test_visitor_id_is_stable_and_salt_dependent():
    first = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first == visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first != visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b")
    assert len(first) == 32
    assert all(char in "0123456789abcdef" for char in first)


def test_salt_ttl_ends_at_next_utc_midnight():
    day = date(2026, 12, 1)
    late = datetime(2026, 12, 1, 23, 59, 0, tzinfo=timezone.utc)
    early = datetime(2026, 12, 1, 0, 0, 10, tzinfo=timezone.utc)
    assert _ttl_until_next_day(day, now=late) == 60
    assert _ttl_until_next_day(day, now=early) == 86390


def test_same_utc_day_keeps_one_salt_and_next_utc_day_rotates():
    store = InMemorySaltStore()
    day = datetime.now(timezone.utc).date()
    first = store.get_or_create(day)
    assert store.get_or_create(day) == first
    assert len(first) == 32
    assert store.get_or_create(day + timedelta(days=1)) != first
    # the salt is not discarded inside the UTC day it belongs to
    assert store.expires_at[day] > datetime.now(timezone.utc)
    assert store.expires_at[day] < store.expires_at[day + timedelta(days=1)]


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"

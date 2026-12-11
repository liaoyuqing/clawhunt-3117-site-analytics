"""Anonymous visitor hash and daily salt rotation."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.services.visitor import InMemorySaltStore, mask, visitor_id


def test_visitor_id_is_stable_and_salt_dependent():
    first = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first == visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first != visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b")
    assert len(first) == 32
    assert all(char in "0123456789abcdef" for char in first)


def test_memory_salt_store_rotates_per_day():
    store = InMemorySaltStore()
    day_one = datetime.now(timezone.utc).date()
    day_two = day_one + timedelta(days=1)
    first = store.get_or_create(day_one)
    assert store.get_or_create(day_one) == first
    second = store.get_or_create(day_two)
    assert len(first) == 32
    assert first != second
    assert store.expires_at[day_one] < store.expires_at[day_two]


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"
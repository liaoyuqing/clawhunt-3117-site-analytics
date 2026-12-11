"""Anonymous visitor hash, daily salt rotation and the UTC day boundary."""
from __future__ import annotations

import hashlib
import hmac
from datetime import date, datetime, timedelta, timezone

import app.services.visitor as visitor_module
from app.services.visitor import (
    InMemorySaltStore,
    RedisSaltStore,
    _ttl_until_next_day,
    mask,
    visitor_id,
)


def test_visitor_id_is_stable_and_salt_dependent():
    first = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first == visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert first != visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b")
    assert len(first) == 32
    assert all(char in "0123456789abcdef" for char in first)


def test_visitor_id_is_hmac_sha256_keyed_by_the_daily_salt():
    expected = hmac.new(
        b"salt-a", b"192.0.2.10|ExampleBrowser/1.0", hashlib.sha256
    ).hexdigest()[:32]
    value = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert value == expected
    assert "192.0.2.10" not in value and "ExampleBrowser" not in value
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


def test_redis_time_overrides_a_manipulated_local_clock(monkeypatch):
    server_epoch = datetime(2026, 12, 2, 0, 0, 5, tzinfo=timezone.utc).timestamp()
    client = _FakeRedis(server_epoch)
    store = RedisSaltStore(client, prefix="test:salt:")

    class LocalClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 1, 23, 59, tzinfo=timezone.utc)

    monkeypatch.setattr(visitor_module, "datetime", LocalClock)
    server_now = store.server_now()
    assert server_now.date() == date(2026, 12, 2)
    assert server_now.tzinfo is timezone.utc
    salt = store.get_or_create(server_now.date())
    assert len(salt) == 32
    assert client.keys["test:salt:2026-12-02"] == salt
    assert client.expiries["test:salt:2026-12-02"] == _ttl_until_next_day(
        server_now.date(), now=server_now
    )


def test_inmemory_store_uses_the_injected_server_clock_only():
    clock = [datetime(2026, 12, 1, 23, 59, 0, tzinfo=timezone.utc)]
    store = InMemorySaltStore(clock=lambda: clock[0])
    day = store.server_now().date()
    first = store.get_or_create(day)
    assert _ttl_until_next_day(day, now=store.server_now()) == 60
    clock[0] = datetime(2026, 12, 2, 0, 0, 5, tzinfo=timezone.utc)
    second = store.get_or_create(store.server_now().date())
    assert second != first


class _FakeRedis:
    def __init__(self, epoch: float):
        self._seconds = int(epoch)
        self._microseconds = int(round((epoch - int(epoch)) * 1_000_000))
        self.keys: dict[str, str] = {}
        self.expiries: dict[str, int] = {}

    def time(self):
        return (self._seconds, self._microseconds)

    def get(self, key):
        return self.keys.get(key)

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.keys:
            return False
        self.keys[key] = value
        if ex is not None:
            self.expiries[key] = ex
        return True

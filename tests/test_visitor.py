"""Anonymous visitor hash and the envelope-encrypted Redis daily salt."""
from __future__ import annotations

import hashlib
import hmac
import inspect
from datetime import date, datetime, timezone

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

import app.services.visitor as visitor_module
from app.config import ConfigError, get_settings, require_salt_at_rest_key
from app.services.visitor import (
    InMemorySaltStore,
    RedisSaltStore,
    SALT_KEY_PREFIX,
    SaltCipher,
    SaltStoreError,
    mask,
    visitor_id,
)

DAY = date(2026, 12, 1)
TEST_KEY = b"\x11" * 32


class FakeRedis:
    def __init__(self, now: datetime):
        self.now = now
        self.values: dict[str, str] = {}
        self.set_calls: list[dict] = []

    def time(self):
        return int(self.now.timestamp()), self.now.microsecond

    def get(self, key: str):
        return self.values.get(key)

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        self.set_calls.append({"key": key, "value": value, "nx": nx, "ex": ex})
        if nx and key in self.values:
            return False
        self.values[key] = value
        return True


class DownRedis:
    def get(self, key: str):
        raise RedisConnectionError("redis down")

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        raise RedisConnectionError("redis down")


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
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a") == expected


def test_in_memory_store_reuses_one_salt_per_utc_day():
    store = InMemorySaltStore()
    first = store.get_or_create(DAY)
    assert first == store.get_or_create(DAY)
    assert first != store.get_or_create(date(2026, 12, 2))
    assert len(bytes.fromhex(first)) == 32


def test_redis_store_writes_an_encrypted_envelope_not_the_salt():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    redis = FakeRedis(now)
    cipher = SaltCipher(TEST_KEY)
    store = RedisSaltStore(redis, cipher)
    salt = store.get_or_create(DAY)
    key = SALT_KEY_PREFIX + DAY.isoformat()
    raw = redis.values[key]
    assert raw != salt
    assert raw.startswith("v1:")
    assert salt not in raw
    assert cipher.decrypt(raw) == salt
    assert len(salt) == 64 and len(bytes.fromhex(salt)) == 32
    assert redis.set_calls[0]["nx"] is True
    assert redis.set_calls[0]["ex"] == 43200
    assert store.get_or_create(DAY) == salt
    assert len(redis.set_calls) == 1


def test_redis_dump_cannot_be_decrypted_without_the_master_key():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    RedisSaltStore(redis, SaltCipher(TEST_KEY)).get_or_create(DAY)
    raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    with pytest.raises(SaltStoreError, match="cannot be decrypted"):
        SaltCipher(b"\x22" * 32).decrypt(raw)
    with pytest.raises(SaltStoreError, match="not an encrypted envelope"):
        SaltCipher(TEST_KEY).decrypt("plaintext-salt")


def test_a_missing_or_short_master_key_is_refused(monkeypatch):
    with pytest.raises(ConfigError, match="exactly 32 bytes"):
        SaltCipher(b"short")
    monkeypatch.setenv("SALT_AT_REST_KEY", "")
    get_settings.cache_clear()
    try:
        with pytest.raises(ConfigError, match="SALT_AT_REST_KEY is required"):
            require_salt_at_rest_key()
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()


def test_redis_ttl_is_at_least_one_second_at_the_utc_boundary():
    now = datetime(2026, 12, 1, 23, 59, 59, 500000, tzinfo=timezone.utc)
    redis = FakeRedis(now)
    RedisSaltStore(redis, SaltCipher(TEST_KEY)).get_or_create(DAY)
    assert redis.set_calls[0]["ex"] == 1


def test_redis_store_reuses_an_existing_envelope_without_writing():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher(TEST_KEY)
    redis.values[SALT_KEY_PREFIX + DAY.isoformat()] = cipher.encrypt("already-stored")
    assert RedisSaltStore(redis, cipher).get_or_create(DAY) == "already-stored"
    assert redis.set_calls == []


def test_redis_unavailable_raises_instead_of_switching_salt():
    with pytest.raises(SaltStoreError, match="Redis salt store unavailable"):
        RedisSaltStore(DownRedis(), SaltCipher(TEST_KEY)).get_or_create(DAY)


def test_salt_is_runtime_redis_data_never_an_env_secret():
    source = inspect.getsource(visitor_module)
    assert "VISITOR_SALT_SECRET" not in source
    assert "daily_salt" not in source
    assert "visitor:salt:" in source
    assert "secrets.token_hex(SALT_BYTES)" in source
    assert "nx=True" in source and "ex=ttl" in source
    assert "AESGCM" in source and "SALT_CIPHER_PREFIX" in source
    assert "require_salt_at_rest_key" in source
    assert "SaltStoreError" in source


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"

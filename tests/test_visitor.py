"""Anonymous visitor hash and the envelope-encrypted Redis daily salt."""
from __future__ import annotations

import hashlib
import hmac
import inspect
from datetime import date, datetime, timezone

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

import app.services.visitor as visitor_module
from app.config import ConfigError, Settings, resolve_salt_keys
from app.services.visitor import (
    InMemorySaltStore,
    RedisSaltStore,
    SALT_KEY_PREFIX,
    SaltCipher,
    SaltStoreError,
    _component_hashes,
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


def test_visitor_id_is_hmac_sha256_over_separate_component_hashes():
    ip_hash = hashlib.sha256(b"192.0.2.10").hexdigest()
    ua_hash = hashlib.sha256(b"ExampleBrowser/1.0").hexdigest()
    expected = hmac.new(
        b"salt-a", (ip_hash + ua_hash).encode("utf-8"), hashlib.sha256
    ).hexdigest()[:32]
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a") == expected


def test_visitor_id_hashes_ip_and_ua_separately():
    ip_hash, ua_hash = _component_hashes("192.0.2.10", "ExampleBrowser/1.0")
    assert ip_hash == hashlib.sha256(b"192.0.2.10").hexdigest()
    assert ua_hash == hashlib.sha256(b"ExampleBrowser/1.0").hexdigest()
    assert len(ip_hash) == 64 and len(ua_hash) == 64
    expected = hmac.new(
        b"salt-a", (ip_hash + ua_hash).encode("utf-8"), hashlib.sha256
    ).hexdigest()[:32]
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a") == expected
    # The old single-HMAC-over-ip|ua construction must not match.
    legacy = hmac.new(
        b"salt-a", b"192.0.2.10|ExampleBrowser/1.0", hashlib.sha256
    ).hexdigest()[:32]
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a") != legacy


def test_visitor_id_changes_per_component():
    base = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert visitor_id("192.0.2.11", "ExampleBrowser/1.0", "salt-a") != base
    assert visitor_id("192.0.2.10", "ExampleBrowser/2.0", "salt-a") != base
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b") != base
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a") == base


def test_in_memory_store_reuses_one_salt_per_utc_day():
    store = InMemorySaltStore()
    first = store.get_or_create(DAY)
    assert first == store.get_or_create(DAY)
    assert first != store.get_or_create(date(2026, 12, 2))
    assert len(bytes.fromhex(first)) == 32


def test_redis_store_writes_an_encrypted_envelope_not_the_salt():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    redis = FakeRedis(now)
    cipher = SaltCipher.from_single_key(TEST_KEY)
    store = RedisSaltStore(redis, cipher)
    salt = store.get_or_create(DAY)
    key = SALT_KEY_PREFIX + DAY.isoformat()
    raw = redis.values[key]
    assert raw != salt
    assert raw.startswith(f"v1:{cipher.primary_key_id}:")
    assert salt not in raw
    assert cipher.decrypt(raw) == salt
    assert len(salt) == 64 and len(bytes.fromhex(salt)) == 32
    assert redis.set_calls[0]["nx"] is True
    assert redis.set_calls[0]["ex"] == 43200
    assert store.get_or_create(DAY) == salt
    assert len(redis.set_calls) == 1


def test_redis_dump_cannot_be_decrypted_without_the_wrapping_key():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    RedisSaltStore(redis, SaltCipher.from_single_key(TEST_KEY)).get_or_create(DAY)
    raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    with pytest.raises(SaltStoreError, match="unknown key id"):
        SaltCipher.from_single_key(b"\x22" * 32).decrypt(raw)
    with pytest.raises(SaltStoreError, match="not an encrypted envelope"):
        SaltCipher.from_single_key(TEST_KEY).decrypt("plaintext-salt")


def test_required_environment_key_is_the_only_default():
    settings = Settings(
        database_url="postgresql+psycopg://analytics@db:5432/site_analytics",
        salt_at_rest_key="11" * 32,
        salt_at_rest_key_previous="",
    )
    primary_id, keys = resolve_salt_keys(settings)
    assert primary_id == hashlib.sha256(bytes.fromhex("11" * 32)).hexdigest()[:8]
    assert set(keys) == {primary_id}
    assert len(keys[primary_id]) == 32
    cipher = SaltCipher.from_settings(settings)
    token = cipher.encrypt("daily-salt")
    assert token.startswith(f"v1:{primary_id}:")
    assert cipher.decrypt(token) == "daily-salt"


def test_missing_environment_key_is_refused():
    settings = Settings(salt_at_rest_key="", salt_at_rest_key_previous="")
    with pytest.raises(ConfigError, match="SALT_AT_REST_KEY is required"):
        resolve_salt_keys(settings)


def test_short_or_malformed_configured_key_is_refused():
    with pytest.raises(ConfigError, match="exactly 32 bytes"):
        SaltCipher.from_single_key(b"short")
    settings = Settings(
        database_url="postgresql+psycopg://analytics@db:5432/site_analytics",
        salt_at_rest_key="not-a-key",
        salt_at_rest_key_previous="",
    )
    with pytest.raises(ConfigError, match="SALT_AT_REST_KEY must be exactly 32 bytes"):
        resolve_salt_keys(settings)


def test_unknown_key_id_regenerates_the_day_salt_and_fails_closed():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    old_cipher = SaltCipher.from_single_key(b"\x11" * 32)
    old_salt = RedisSaltStore(redis, old_cipher).get_or_create(DAY)
    old_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    new_cipher = SaltCipher.from_single_key(b"\x22" * 32)
    store = RedisSaltStore(redis, new_cipher)
    with pytest.raises(SaltStoreError, match="regenerated salt and failed closed"):
        store.get_or_create(DAY)
    new_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert new_raw != old_raw
    assert new_raw.startswith(f"v1:{new_cipher.primary_key_id}:")
    assert old_salt not in new_raw
    new_salt = new_cipher.decrypt(new_raw)
    assert new_salt != old_salt
    assert store.get_or_create(DAY) == new_salt


def test_previous_override_key_is_rewrapped_to_the_primary_key():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    old_key = b"\x11" * 32
    new_key = b"\x22" * 32
    old_cipher = SaltCipher.from_single_key(old_key)
    old_salt = RedisSaltStore(redis, old_cipher).get_or_create(DAY)
    old_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    new_cipher = SaltCipher.from_single_key(new_key, previous=[old_key])
    store = RedisSaltStore(redis, new_cipher)
    assert store.get_or_create(DAY) == old_salt
    new_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert new_raw != old_raw
    assert new_raw.startswith(f"v1:{new_cipher.primary_key_id}:")
    assert new_cipher.decrypt(new_raw) == old_salt
    assert redis.set_calls[-1]["nx"] is False


def test_redis_ttl_is_at_least_one_second_at_the_utc_boundary():
    now = datetime(2026, 12, 1, 23, 59, 59, 500000, tzinfo=timezone.utc)
    redis = FakeRedis(now)
    RedisSaltStore(redis, SaltCipher.from_single_key(TEST_KEY)).get_or_create(DAY)
    assert redis.set_calls[0]["ex"] == 1


def test_redis_store_reuses_an_existing_envelope_without_writing():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(TEST_KEY)
    redis.values[SALT_KEY_PREFIX + DAY.isoformat()] = cipher.encrypt("already-stored")
    assert RedisSaltStore(redis, cipher).get_or_create(DAY) == "already-stored"
    assert redis.set_calls == []


def test_redis_unavailable_raises_instead_of_switching_salt():
    with pytest.raises(SaltStoreError, match="Redis salt store unavailable"):
        RedisSaltStore(DownRedis(), SaltCipher.from_single_key(TEST_KEY)).get_or_create(DAY)


def test_salt_is_runtime_redis_data_never_an_env_secret():
    source = inspect.getsource(visitor_module)
    assert "VISITOR_SALT_SECRET" not in source
    assert "daily_salt" not in source
    assert "visitor:salt:" in source
    assert "secrets.token_hex(SALT_BYTES)" in source
    assert "nx=True" in source and "ex=ttl" in source
    assert "AESGCM" in source and "SALT_CIPHER_PREFIX" in source
    assert "SaltCipher.from_settings" in source
    assert "regenerated salt and failed closed" in source
    assert "require_salt_at_rest_key" not in source
    assert "HKDF" not in source
    assert "derive_salt_key" not in source
    assert "SaltStoreError" in source


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"

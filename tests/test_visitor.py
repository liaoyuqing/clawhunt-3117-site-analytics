"""Anonymous visitor hash and the envelope-encrypted Redis daily salt."""
from __future__ import annotations

import hashlib
import inspect
import logging
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

import app.services.visitor as visitor_module
from app.config import ConfigError, Settings, get_settings, resolve_salt_keys
from app.services.visitor import (
    DailySaltStore,
    DegradedSaltStore,
    DeterministicSaltStore,
    InMemorySaltStore,
    RedisSaltStore,
    SALT_KEY_PREFIX,
    VISITOR_NAMESPACE,
    SaltCipher,
    SaltStoreError,
    _component_hashes,
    derive_visitor_id,
    get_salt_store,
    mask,
    normalize_input,
    trusted_client_ip,
    derive_daily_salt,
    visitor_id,
)

DAY = date(2026, 12, 1)
TEST_KEY = b"\x11" * 32


class FakeRedis:
    def __init__(self, now: datetime):
        self.now = now
        self.values: dict[str, str] = {}
        self.set_calls: list[dict] = []
        self.get_calls: list[str] = []
        self.expire_calls: list[tuple[str, int]] = []
        self.ttls: dict[str, int] = {}

    def time(self):
        return int(self.now.timestamp()), self.now.microsecond

    def get(self, key: str):
        self.get_calls.append(key)
        return self.values.get(key)

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        self.set_calls.append({"key": key, "value": value, "nx": nx, "ex": ex})
        if nx and key in self.values:
            return False
        self.values[key] = value
        if ex is None:
            self.ttls.pop(key, None)
        else:
            self.ttls[key] = ex
        return True

    def ttl(self, key: str):
        if key not in self.values:
            return -2
        return self.ttls.get(key, -1)

    def expire(self, key: str, seconds: int):
        self.expire_calls.append((key, seconds))
        if key not in self.values:
            return False
        self.ttls[key] = seconds
        return True


class DownRedis:
    def get(self, key: str):
        raise RedisConnectionError("redis down")

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        raise RedisConnectionError("redis down")


def test_visitor_id_is_a_uuid():
    value = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert isinstance(value, str)
    parsed = uuid.UUID(value)
    assert str(parsed) == value


def test_visitor_id_is_uuid5_over_salt_and_component_hashes():
    ip_hash, ua_hash = _component_hashes("192.0.2.10", "ExampleBrowser/1.0")
    expected = str(uuid.uuid5(VISITOR_NAMESPACE, f"salt-a:{ip_hash}:{ua_hash}"))
    actual = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert actual == expected
    assert len(uuid.UUID(expected).bytes) == 16


def test_visitor_id_derivation_is_stable():
    first = derive_visitor_id("salt-a", "a" * 64, "b" * 64)
    second = derive_visitor_id("salt-a", "a" * 64, "b" * 64)
    assert first == second
    assert first != derive_visitor_id("salt-a", "c" * 64, "b" * 64)
    assert first != derive_visitor_id("salt-b", "a" * 64, "b" * 64)


def test_visitor_id_is_a_standard_uuid_v5():
    value = derive_visitor_id(b"salt-a", "a" * 64, "b" * 64)
    assert value.version == 5
    assert value.variant == uuid.RFC_4122
    assert len(value.bytes) == 16
    expected = uuid.uuid5(VISITOR_NAMESPACE, b"salt-a".hex() + ":" + "a" * 64 + ":" + "b" * 64)
    assert value == expected


def test_visitor_id_separates_inputs_that_differ_only_in_the_last_byte():
    tail_one = "a" * 63 + "b"
    tail_two = "a" * 63 + "c"
    first = derive_visitor_id("salt-a", tail_one, "b" * 64)
    second = derive_visitor_id("salt-a", tail_two, "b" * 64)
    assert first != second
    assert derive_visitor_id("salt-a", tail_one, "b" * 64) == first
    assert uuid.UUID(str(first)).version == 5


def test_visitor_id_roundtrip_sqlite_and_ddl():
    from sqlalchemy import Column, MetaData, Table, create_engine, select
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.schema import CreateTable

    from app.models import VisitorUUID

    value = derive_visitor_id("salt-a", "a" * 64, "b" * 64)
    engine = create_engine("sqlite://")
    metadata = MetaData()
    table = Table(
        "visitor_roundtrip",
        metadata,
        Column("visitor_id", VisitorUUID, primary_key=True),
    )
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(table.insert().values(visitor_id=value))
        stored = conn.execute(select(table.c.visitor_id)).scalar_one()
    assert stored == value
    ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
    assert "UUID" in ddl


def test_visitor_id_requires_the_salt():
    first = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    second = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b")
    assert first != second


def test_visitor_id_stable_and_changes_per_component():
    base = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert base == visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert visitor_id("192.0.2.11", "ExampleBrowser/1.0", "salt-a") != base
    assert visitor_id("192.0.2.10", "ExampleBrowser/2.0", "salt-a") != base


def test_visitor_id_changes_per_component():
    base = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert visitor_id("192.0.2.11", "ExampleBrowser/1.0", "salt-a") != base
    assert visitor_id("192.0.2.10", "ExampleBrowser/2.0", "salt-a") != base


def test_visitor_id_changes_daily_salt():
    base = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-a")
    assert visitor_id("192.0.2.10", "ExampleBrowser/1.0", "salt-b") != base


def test_visitor_id_differs_across_days_for_same_ip_ua():
    first = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "2026-12-01")
    second = visitor_id("192.0.2.10", "ExampleBrowser/1.0", "2026-12-02")
    assert first != second


def test_salt_is_random_256_bit():
    first = InMemorySaltStore().get_or_create()
    second = InMemorySaltStore().get_or_create()
    assert len(first) == 64
    assert len(bytes.fromhex(first)) == 32
    assert first != second


def test_daily_salt_is_hkdf_deterministic_per_day():
    key = b"\x11" * 32
    assert derive_daily_salt(DAY, key) == derive_daily_salt(DAY, key)
    assert derive_daily_salt(DAY, key) != derive_daily_salt(DAY + timedelta(days=1), key)


def test_two_instances_derive_the_same_daily_salt():
    key = b"\x11" * 32
    first = DeterministicSaltStore(key=key).get_or_create(DAY)
    second = DeterministicSaltStore(key=key).get_or_create(DAY)
    assert first == second
    assert len(bytes.fromhex(first)) == 32


def test_daily_salt_store_first_and_second_instance_agree():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(TEST_KEY)
    first = DailySaltStore(redis, cipher).get_or_create(DAY)
    second = DailySaltStore(redis, cipher).get_or_create(DAY)
    assert first == second
    assert redis.set_calls[0]["ex"] == 43260
    assert redis.set_calls[0]["nx"] is True


def test_daily_salt_store_fails_closed_when_redis_is_down(monkeypatch):
    monkeypatch.setenv("SALT_AT_REST_KEY", "11" * 32)
    monkeypatch.delenv("ALLOW_DEGRADED_SALT", raising=False)
    get_settings.cache_clear()
    try:
        with pytest.raises(SaltStoreError, match="Redis TIME failed"):
            DailySaltStore(
                DownRedis(), SaltCipher.from_single_key(TEST_KEY)
            ).get_or_create(DAY)
    finally:
        get_settings.cache_clear()


def test_degraded_salt_needs_the_explicit_switch(caplog, monkeypatch):
    monkeypatch.setenv("SALT_AT_REST_KEY", "11" * 32)
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6390/0")
    monkeypatch.delenv("ALLOW_DEGRADED_SALT", raising=False)
    get_settings.cache_clear()
    try:
        plain = get_salt_store()
        assert isinstance(plain, DailySaltStore)
        with pytest.raises(SaltStoreError, match="Redis TIME failed"):
            plain.get_or_create(DAY)
        monkeypatch.setenv("ALLOW_DEGRADED_SALT", "1")
        get_settings.cache_clear()
        with caplog.at_level(logging.WARNING, logger="app.services.visitor"):
            store = get_salt_store()
        assert isinstance(store, DegradedSaltStore)
        salt = store.get_or_create(DAY)
        assert len(bytes.fromhex(salt)) == 32
        assert "degraded salt mode" in caplog.text
    finally:
        monkeypatch.delenv("ALLOW_DEGRADED_SALT", raising=False)
        get_settings.cache_clear()


def test_in_memory_store_reuses_one_salt_per_utc_day():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    store = InMemorySaltStore(lambda: now)
    first = store.get_or_create()
    assert first == store.get_or_create()
    now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
    assert first != store.get_or_create()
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
    assert redis.set_calls[0]["ex"] == 43260
    assert store.get_or_create(DAY) == salt
    assert len(redis.set_calls) == 1


def test_salt_rotates_without_any_scheduler():
    visitor_module.reset_salt_regenerated_total()
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    store = RedisSaltStore(redis, SaltCipher.from_single_key(TEST_KEY))
    day_one = store.get_or_create()
    day_one_key = f"{SALT_KEY_PREFIX}{DAY.isoformat()}"
    calls_before_next_day = len(redis.get_calls)

    # No task is invoked: only the request clock moves to the next UTC day.
    redis.now = datetime(2026, 12, 2, 0, 0, 1, tzinfo=timezone.utc)
    day_two = store.get_or_create()
    day_two_key = f"{SALT_KEY_PREFIX}{(DAY + timedelta(days=1)).isoformat()}"

    assert day_two != day_one
    assert day_one_key in redis.values and day_two_key in redis.values
    assert all(key != day_one_key for key in redis.get_calls[calls_before_next_day:])
    assert visitor_module.salt_regenerated_total() == 2


def test_salt_key_is_date_scoped():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    RedisSaltStore(redis, SaltCipher.from_single_key(TEST_KEY)).get_or_create()
    assert redis.set_calls[0]["key"] == f"{SALT_KEY_PREFIX}{DAY.isoformat()}"
    assert SALT_KEY_PREFIX == "site:analytics:salt:"


def test_stale_previous_day_key_is_ignored():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(TEST_KEY)
    stale_key = f"{SALT_KEY_PREFIX}{(DAY - timedelta(days=1)).isoformat()}"
    redis.values[stale_key] = cipher.encrypt("stale-salt")

    salt = RedisSaltStore(redis, cipher).get_or_create()
    assert salt != "stale-salt"
    assert stale_key not in redis.get_calls
    assert stale_key in redis.values


def test_ttl_is_fixed_up_when_key_lacks_expiry():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(TEST_KEY)
    key = f"{SALT_KEY_PREFIX}{DAY.isoformat()}"
    redis.values[key] = cipher.encrypt("stored-salt")

    assert RedisSaltStore(redis, cipher).get_or_create() == "stored-salt"
    assert redis.ttl(key) == 43260
    assert redis.expire_calls == [(key, 43260)]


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
    assert redis.set_calls[0]["ex"] == 60


def test_redis_store_reuses_an_existing_envelope_without_writing():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(TEST_KEY)
    redis.values[SALT_KEY_PREFIX + DAY.isoformat()] = cipher.encrypt("already-stored")
    assert RedisSaltStore(redis, cipher).get_or_create(DAY) == "already-stored"
    assert redis.set_calls == []


def test_redis_unavailable_raises_instead_of_switching_salt():
    with pytest.raises(SaltStoreError, match="Redis TIME failed"):
        RedisSaltStore(DownRedis(), SaltCipher.from_single_key(TEST_KEY)).get_or_create(DAY)


def test_salt_is_derived_from_the_deployment_key_not_redis():
    source = inspect.getsource(visitor_module)
    assert "VISITOR_SALT_SECRET" not in source
    assert "derive_daily_salt" in source
    assert "HKDF" in source
    assert "site-analytics/visitor-salt" in source
    assert "AESGCM" in source and "SALT_CIPHER_PREFIX" in source
    assert "SaltStoreError" in source


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"


def test_invalid_ip_is_dropped_not_used():
    assert normalize_input("not-an-ip", "UA") == ("", "UA")
    assert visitor_id("not-an-ip", "UA", "salt-a") == visitor_id("", "UA", "salt-a")


def test_ua_is_truncated_and_control_chars_stripped():
    ip, ua = normalize_input("192.0.2.10", "  A\x00B\n  C  ")
    assert ip == "192.0.2.10"
    assert ua == "AB C"
    assert len(normalize_input("192.0.2.10", "x" * 600)[1]) == 512


def test_forwarded_for_only_trusted_when_enabled():
    trusted = Settings(trust_proxy=True, trusted_proxies="10.0.0.0/8")
    assert trusted_client_ip("10.1.2.3", "203.0.113.9", trusted) == "203.0.113.9"
    off = Settings(trust_proxy=False, trusted_proxies="10.0.0.0/8")
    assert trusted_client_ip("10.1.2.3", "203.0.113.9", off) == "10.1.2.3"


def test_untrusted_header_is_ignored():
    settings = Settings(trust_proxy=True, trusted_proxies="10.0.0.0/8")
    assert trusted_client_ip("192.0.2.44", "203.0.113.9", settings) == "192.0.2.44"

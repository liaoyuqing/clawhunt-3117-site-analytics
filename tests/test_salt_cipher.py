"""Required salt-at-rest key, envelope rotation and fail-closed behaviour."""
from __future__ import annotations

import hashlib
import io
import logging
import os
from datetime import date, datetime, timezone
from types import SimpleNamespace

import pytest

from app.api.collect import collect_events
from app.config import ConfigError, Settings, get_settings, resolve_salt_keys, salt_key_id
from app.main import create_app
from app.services.visitor import (
    RedisSaltStore,
    SALT_KEY_PREFIX,
    SaltCipher,
    SaltStoreError,
    reset_salt_regenerated_total,
    salt_regenerated_total,
    visitor_id,
)

DAY = date(2026, 12, 1)


class FakeRedis:
    def __init__(self, now: datetime):
        self.now = now
        self.values: dict[str, str] = {}
        self.set_calls: list[dict] = []
        self.ttls: dict[str, int] = {}

    def time(self):
        return int(self.now.timestamp()), self.now.microsecond

    def get(self, key: str):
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
        if key not in self.values:
            return False
        self.ttls[key] = seconds
        return True


class FakeRequest:
    headers = {"origin": "https://site.example.com", "user-agent": "Example/1.0"}
    client = SimpleNamespace(host="192.0.2.10")


class FakeSession:
    """Only the clock query is allowed before the salt store fails."""

    def __init__(self):
        self.added: list[object] = []
        self.commits = 0

    def execute(self, statement, *args, **kwargs):
        now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        return SimpleNamespace(scalar_one=lambda: now)

    def add(self, row):
        self.added.append(row)

    def commit(self):
        self.commits += 1


def test_missing_key_aborts_startup_with_an_actionable_message(monkeypatch):
    original = os.environ.get("SALT_AT_REST_KEY", "")
    monkeypatch.delenv("SALT_AT_REST_KEY", raising=False)
    get_settings.cache_clear()
    try:
        with pytest.raises(ConfigError) as error:
            create_app()
    finally:
        monkeypatch.setenv("SALT_AT_REST_KEY", original)
        get_settings.cache_clear()
    message = str(error.value)
    assert "application startup aborted" in message
    assert "SALT_AT_REST_KEY is required" in message
    assert "scripts/gen_salt_key.py" in message


def test_malformed_key_aborts_startup_with_the_format(monkeypatch):
    original = os.environ.get("SALT_AT_REST_KEY", "")
    monkeypatch.setenv("SALT_AT_REST_KEY", "not-a-32-byte-key")
    get_settings.cache_clear()
    try:
        with pytest.raises(ConfigError, match="exactly 32 bytes"):
            create_app()
    finally:
        monkeypatch.setenv("SALT_AT_REST_KEY", original)
        get_settings.cache_clear()


def test_current_key_encrypts_and_key_id_is_the_key_hash_prefix():
    key = b"\x11" * 32
    cipher = SaltCipher.from_single_key(key)
    assert cipher.primary_key_id == hashlib.sha256(key).hexdigest()[:8]
    token = cipher.encrypt("daily-salt")
    assert token.startswith(f"v1:{cipher.primary_key_id}:")
    assert cipher.decrypt(token) == "daily-salt"


def test_envelope_key_is_not_the_daily_salt():
    key = b"\x11" * 32
    cipher = SaltCipher.from_single_key(key)
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    salt = RedisSaltStore(redis, cipher).get_or_create(DAY)
    assert bytes.fromhex(salt) != key
    assert len(bytes.fromhex(salt)) == 32
    same = visitor_id("192.0.2.10", "Example/1.0", salt)
    assert visitor_id("192.0.2.10", "Example/1.0", salt) == same
    assert visitor_id("192.0.2.10", "Example/1.0", salt + "x") != same


def test_previous_key_reads_and_is_rewrapped_with_the_current_key():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    old_key = b"\x11" * 32
    new_key = b"\x22" * 32
    old_cipher = SaltCipher.from_single_key(old_key)
    old_salt = RedisSaltStore(redis, old_cipher).get_or_create(DAY)
    old_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert old_raw.startswith(f"v1:{old_cipher.primary_key_id}:")

    new_cipher = SaltCipher.from_single_key(new_key, previous=[old_key])
    store = RedisSaltStore(redis, new_cipher)
    assert store.get_or_create(DAY) == old_salt
    new_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert new_raw != old_raw
    assert new_raw.startswith(f"v1:{new_cipher.primary_key_id}:")
    assert new_cipher.decrypt(new_raw) == old_salt
    assert redis.set_calls[-1]["nx"] is False


def test_both_keys_mismatch_regenerates_with_no_plaintext_and_returns_503():
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    third_cipher = SaltCipher.from_single_key(b"\x33" * 32)
    old_salt = RedisSaltStore(redis, third_cipher).get_or_create(DAY)
    old_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]

    current = b"\x11" * 32
    previous = b"\x22" * 32
    cipher = SaltCipher.from_single_key(current, previous=[previous])
    store = RedisSaltStore(redis, cipher)
    with pytest.raises(SaltStoreError, match="regenerated salt and failed closed"):
        store.get_or_create(DAY)
    new_raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert new_raw != old_raw
    assert new_raw.startswith(f"v1:{cipher.primary_key_id}:")
    assert not new_raw.startswith("v1:" + old_raw[len("v1:"):])
    assert old_salt not in new_raw
    assert cipher.decrypt(new_raw) != old_salt

    # Re-arm the mismatched envelope so the route itself sees the failure and
    # must return 503 before it reaches ensure_partition/add/commit.
    redis.values[SALT_KEY_PREFIX + DAY.isoformat()] = old_raw
    session = FakeSession()
    response = collect_events(
        FakeRequest(),
        {"event": "page_view"},
        session=session,
        salt_store=store,
        x_site_id=None,
    )
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "1"
    assert session.added == []
    assert session.commits == 0


def test_override_mode_still_stores_ciphertext_only():
    key = b"\x44" * 32
    old_key = b"\x55" * 32
    settings = Settings(
        salt_at_rest_key=key.hex(),
        salt_at_rest_key_previous=old_key.hex(),
    )
    primary_id, ring = resolve_salt_keys(settings)
    assert primary_id == salt_key_id(key)
    assert set(ring) == {primary_id, salt_key_id(old_key)}
    cipher = SaltCipher.from_settings(settings)
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    salt = RedisSaltStore(redis, cipher).get_or_create(DAY)
    raw = redis.values[SALT_KEY_PREFIX + DAY.isoformat()]
    assert raw.startswith(f"v1:{primary_id}:")
    assert raw != salt
    assert salt not in raw
    assert cipher.decrypt(raw) == salt


def test_salt_regenerated_when_redis_lost():
    reset_salt_regenerated_total()
    redis = FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
    cipher = SaltCipher.from_single_key(b"\x11" * 32)
    store = RedisSaltStore(redis, cipher)
    session = FakeSession()
    stream = io.StringIO()
    visitor_logger = logging.getLogger("app.services.visitor")
    handler = logging.StreamHandler(stream)
    old_level = visitor_logger.level
    visitor_logger.addHandler(handler)
    visitor_logger.setLevel(logging.WARNING)
    try:
        response = collect_events(
            FakeRequest(),
            {"event": "page_view", "path": "/"},
            session=session,
            salt_store=store,
            x_site_id=None,
        )
    finally:
        visitor_logger.removeHandler(handler)
        visitor_logger.setLevel(old_level)
    assert response.status_code == 204
    assert len(session.added) == 1
    assert salt_regenerated_total() == 1
    logged = stream.getvalue()
    assert "daily salt was absent" in logged
    assert "192.0.2.10" not in logged
    assert "Example/1.0" not in logged
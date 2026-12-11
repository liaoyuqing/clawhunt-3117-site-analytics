"""Anonymous visitor hash and stateless daily salt derivation."""
from __future__ import annotations

import hashlib
import hmac
import inspect
from datetime import date

import pytest

import app.services.visitor as visitor_module
from app.config import ConfigError, Settings
from app.services.visitor import daily_salt, mask, visitor_id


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


def test_daily_salt_is_deterministic_for_one_utc_day():
    secret = "root-secret-for-tests"
    expected = hmac.new(
        secret.encode("utf-8"), b"salt:2026-12-01", hashlib.sha256
    ).hexdigest()[:32]
    assert daily_salt(date(2026, 12, 1), secret) == expected
    assert daily_salt(date(2026, 12, 1), secret) == expected
    assert len(expected) == 32


def test_daily_salt_rotates_across_utc_days_and_root_secrets():
    day = date(2026, 12, 1)
    first = daily_salt(day, "root-a")
    assert daily_salt(date(2026, 12, 2), "root-a") != first
    assert daily_salt(day, "root-b") != first
    assert daily_salt(day, "root-a") == first


def test_missing_or_blank_root_secret_raises_config_error():
    for value in ("", "   "):
        with pytest.raises(ConfigError, match="VISITOR_SALT_SECRET"):
            daily_salt(date(2026, 12, 1), value)


def test_settings_refuse_a_missing_root_secret_at_startup():
    with pytest.raises(ConfigError, match="VISITOR_SALT_SECRET"):
        Settings(visitor_salt_secret="").require_visitor_salt_secret()


def test_daily_salt_has_no_redis_or_process_clock_dependency():
    source = inspect.getsource(visitor_module)
    assert "RedisSaltStore" not in source and "from redis" not in source
    assert "server_now" not in source and "secrets.token_hex" not in source
    assert daily_salt(date(2026, 12, 1), "offline-secret")


def test_mask_hides_the_raw_value():
    raw = "ExampleBrowser/1.0"
    assert mask(raw) != raw
    assert len(mask(raw)) == 8
    assert mask("") == "-"

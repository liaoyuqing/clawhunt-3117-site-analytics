"""verify_offline self-containment and production key requirement."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from app.config import ConfigError, get_settings
from app.main import create_app
from app.services.visitor import DailySaltStore, SaltStoreError, get_salt_store

ROOT = Path(__file__).resolve().parents[1]


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        "verify_offline", ROOT / "scripts" / "verify_offline.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_verify_offline_generates_ephemeral_key(monkeypatch, capsys):
    monkeypatch.delenv("SALT_AT_REST_KEY", raising=False)
    get_settings.cache_clear()
    verify = _load_verify()
    monkeypatch.setattr(verify, "_run", lambda: 0)
    assert verify.main() == 0
    out = capsys.readouterr().out
    assert "generated an ephemeral key" in out
    assert "SALT_AT_REST_KEY" not in __import__("os").environ


def test_verify_uses_fakeredis_without_redis_url(monkeypatch, capsys):
    monkeypatch.delenv("SALT_AT_REST_KEY", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    get_settings.cache_clear()
    verify = _load_verify()
    monkeypatch.setattr(verify, "_run", lambda: 0)
    assert verify.main() == 0
    out = capsys.readouterr().out
    assert "[verify] REDIS_URL not set; using in-process fakeredis" in out
    assert "REDIS_URL" not in __import__("os").environ


def test_get_salt_store_fails_closed_when_redis_is_unreachable(monkeypatch):
    monkeypatch.setenv("SALT_AT_REST_KEY", "11" * 32)
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6390/0")
    monkeypatch.delenv("ALLOW_DEGRADED_SALT", raising=False)
    get_settings.cache_clear()
    try:
        store = get_salt_store()
        assert isinstance(store, DailySaltStore)
        with pytest.raises(SaltStoreError, match="Redis TIME failed"):
            store.get_or_create()
    finally:
        get_settings.cache_clear()


def test_production_startup_still_requires_key(monkeypatch):
    monkeypatch.delenv("SALT_AT_REST_KEY", raising=False)
    get_settings.cache_clear()
    with pytest.raises(ConfigError, match="SALT_AT_REST_KEY is required"):
        create_app()

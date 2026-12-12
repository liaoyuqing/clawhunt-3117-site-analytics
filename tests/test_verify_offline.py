"""verify_offline self-containment and production key requirement."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from app.config import ConfigError, get_settings
from app.main import create_app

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


def test_production_startup_still_requires_key(monkeypatch):
    monkeypatch.delenv("SALT_AT_REST_KEY", raising=False)
    get_settings.cache_clear()
    with pytest.raises(ConfigError, match="SALT_AT_REST_KEY is required"):
        create_app()

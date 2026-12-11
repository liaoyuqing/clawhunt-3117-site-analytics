"""Fixtures.

The PostgreSQL 16 database is optional: without TEST_DATABASE_URL the
pytest run still executes every offline test (visitor, privacy, redaction,
referrer/utm, retention helpers) and skips only the tests that need a real
migrated database.  That keeps a clean check-out verifiable without any
external service; scripts/verify_offline.py is the one-command entry point.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
PG_AVAILABLE = bool(TEST_DATABASE_URL)

if PG_AVAILABLE:
    if "3117" not in TEST_DATABASE_URL:
        raise RuntimeError("refusing to reset a database that is not dedicated to this order")
    os.environ["DATABASE_URL"] = TEST_DATABASE_URL

# SALT_AT_REST_KEY is required at startup.  The suite supplies a fixed test-only
# key (64 hex characters); tests that exercise the missing-key path remove it
# with monkeypatch and clear the settings cache.
os.environ.setdefault("SALT_AT_REST_KEY", "11" * 32)
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6379/15")
os.environ.setdefault(
    "REGISTERED_SITE_IDS",
    "11111111-1111-4111-8111-111111111111,"
    "22222222-2222-4222-8222-222222222222",
)
os.environ.setdefault("ALLOWED_ORIGINS", "https://site.example.com")

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services.visitor import InMemorySaltStore, get_salt_store  # noqa: E402


@pytest.fixture(scope="session")
def engine():
    if not PG_AVAILABLE:
        pytest.skip("TEST_DATABASE_URL is not set; PostgreSQL 16 checks are optional")
    eng = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    yield eng
    eng.dispose()


@pytest.fixture(scope="session")
def migrated(engine):
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    get_settings.cache_clear()
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "alembic"))
    # configparser interpolation: a % in a password must be escaped
    config.set_main_option("sqlalchemy.url", TEST_DATABASE_URL.replace("%", "%%"))
    command.upgrade(config, "head")
    yield


def _truncate(engine) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE site_analytics_event, site_analytics_daily, "
                "site_analytics_purge_audit"
            )
        )


@pytest.fixture
def db_session(migrated, engine):
    with Session(engine) as session:
        yield session
    _truncate(engine)


@pytest.fixture
def client(migrated, engine):
    store = InMemorySaltStore()
    app.dependency_overrides[get_salt_store] = lambda: store
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    _truncate(engine)

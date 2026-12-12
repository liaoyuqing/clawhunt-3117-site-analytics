"""AC2 column proof, collected by the standard pytest suite without a DB."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.dialects import postgresql

from app.models import SiteAnalyticsEvent, VisitorUUID

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "alembic" / "versions" / "20261211_0001_site_analytics.py"
RAW_PII = frozenset({"ip", "ua", "user_agent", "remote_addr", "raw_ip", "ip_address", "client_ip", "cookie", "cookies", "headers", "query"})


def _model_columns() -> set[str]:
    return {column.name for column in SiteAnalyticsEvent.__table__.columns}


def _migration_columns() -> set[str]:
    source = MIGRATION.read_text(encoding="utf-8")
    ddl = source.split("CREATE TABLE site_analytics_event (", 1)[1].split(") PARTITION BY", 1)[0]
    return set(re.findall(r"^\s{4}([a-z_]+)\s+(?:UUID|VARCHAR|CHAR|JSONB|TIMESTAMPTZ)", ddl, re.M))


def test_model_has_exactly_17_columns_and_no_raw_pii():
    columns = _model_columns()
    assert len(columns) == 17
    assert columns.isdisjoint(RAW_PII)


def test_migration_column_set_matches_the_model():
    assert _migration_columns() == _model_columns()


def test_visitor_id_ddl_and_pg_type_are_uuid():
    source = MIGRATION.read_text(encoding="utf-8")
    assert re.search(r"^\s+visitor_id UUID NOT NULL,", source, re.M)
    assert not re.search(r"visitor_id\s+CHAR\(", source)
    impl = VisitorUUID().load_dialect_impl(postgresql.dialect())
    assert "UUID" in type(impl).__name__.upper()


def test_props_check_constraint_is_declared():
    source = MIGRATION.read_text(encoding="utf-8")
    assert "ck_site_analytics_event_props_keys" in source
    assert "props ? 'field_name'" in source
    assert "(props - 'field_name') = '{}'::jsonb" in source


def test_pg_schema_has_the_same_no_pii_columns():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL is not set; PostgreSQL-only check")
    if "3117" not in url:
        pytest.skip("not the dedicated 3117 database")
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            columns = set(connection.execute(text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'site_analytics_event'"
            )).scalars().all())
    finally:
        engine.dispose()
    assert len(columns) == 17
    assert columns.isdisjoint(RAW_PII)
    assert columns == _model_columns()

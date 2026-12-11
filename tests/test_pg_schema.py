"""Authoritative PostgreSQL 16 schema assertions for AC2 and AC3.

These run against the migrated real database, not SQLite: the Alembic
migration is the only source of partitioning, so only PostgreSQL can prove
the parent relkind, the monthly partitions and the absence of an IP column.
"""
from __future__ import annotations

import re

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

EXPECTED_COLUMNS = {
    "id", "org_id", "site_id", "event_name", "visitor_id", "path",
    "referrer_domain", "utm", "device_type", "step", "field_name", "props",
    "occurred_at", "created_at", "created_by", "updated_at", "deleted_at",
}
BANNED = re.compile(r"(^|_)(ip|ip_address|remote_addr|client_ip|user_agent|ua)($|_)")
PARTITION_NAME = re.compile(r"^site_analytics_event_\d{6}$")


def test_pg_event_columns_are_exactly_seventeen_and_have_no_ip(engine):
    with engine.connect() as conn:
        columns = conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_event' "
            "ORDER BY ordinal_position"
        )).scalars().all()
    assert len(columns) == 17, columns
    assert set(columns) == EXPECTED_COLUMNS, sorted(set(columns) ^ EXPECTED_COLUMNS)
    offenders = [name for name in columns if BANNED.search(name)]
    assert offenders == [], offenders
    assert not any(name in {"ip", "ua", "user_agent"} for name in columns)


def test_pg_parent_is_partitioned_and_monthly_partitions_match_names(engine):
    with engine.connect() as conn:
        relkind = conn.execute(text(
            "SELECT relkind FROM pg_class WHERE relname = 'site_analytics_event'"
        )).scalar_one()
        partitions = conn.execute(text(
            "SELECT child.relname FROM pg_inherits "
            "JOIN pg_class parent ON parent.oid = pg_inherits.inhparent "
            "JOIN pg_class child ON child.oid = pg_inherits.inhrelid "
            "WHERE parent.relname = 'site_analytics_event' ORDER BY child.relname"
        )).scalars().all()
    assert relkind == "p"
    assert len(partitions) >= 3, partitions
    assert all(PARTITION_NAME.match(name) for name in partitions), partitions


def test_pg_purge_audit_table_has_the_expected_columns(engine):
    with engine.connect() as conn:
        columns = conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_purge_audit' "
            "ORDER BY ordinal_position"
        )).scalars().all()
        kind = conn.execute(text(
            "SELECT relkind FROM pg_class WHERE relname = 'site_analytics_purge_audit'"
        )).scalar_one()
    assert columns == [
        "id", "partition_name", "rows_in_partition", "mode", "dry_run",
        "executed_at", "executed_by",
    ]
    assert kind == "r"


def test_pg_rejects_an_insert_with_an_ip_column(engine):
    with pytest.raises(DBAPIError, match="ip"):
        with engine.connect() as conn:
            conn.execute(text(
                "INSERT INTO site_analytics_event "
                "(id, site_id, event_name, visitor_id, occurred_at, ip) VALUES "
                "('00000000-0000-4000-8000-000000000001', "
                "'11111111-1111-4111-8111-111111111111', 'page_view', "
                "'00000000-0000-4000-8000-000000000001', "
                "'2026-12-01T00:00:00Z', 'not-an-ip')"
            ))


def test_pg_visitor_id_is_uuid_and_parses(engine):
    with engine.connect() as conn:
        data_type = conn.execute(text(
            "SELECT data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_event' "
            "AND column_name = 'visitor_id'"
        )).scalar_one()
    assert data_type == "uuid"

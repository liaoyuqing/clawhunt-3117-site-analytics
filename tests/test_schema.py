"""AC2: no raw IP or full user-agent column exists in the event table."""
from __future__ import annotations

import re

from sqlalchemy import text

EXPECTED_COLUMNS = {
    "id",
    "org_id",
    "site_id",
    "event_name",
    "visitor_id",
    "path",
    "referrer_domain",
    "utm",
    "device_type",
    "step",
    "field_name",
    "props",
    "occurred_at",
    "created_at",
    "created_by",
    "updated_at",
    "deleted_at",
}
BANNED = re.compile(r"(^|_)(ip|ip_address|remote_addr|client_ip|user_agent|ua)($|_)")


def test_event_column_set_is_exact(engine):
    with engine.connect() as conn:
        columns = conn.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'site_analytics_event'"
            )
        ).scalars().all()
    assert set(columns) == EXPECTED_COLUMNS


def test_visitor_id_column_holds_the_full_sha256(engine):
    with engine.connect() as conn:
        length = conn.execute(
            text(
                "SELECT character_maximum_length FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'site_analytics_event' "
                "AND column_name = 'visitor_id'"
            )
        ).scalar_one()
    assert length == 64


def test_event_table_has_no_ip_or_user_agent_column(engine):
    with engine.connect() as conn:
        columns = conn.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'site_analytics_event'"
            )
        ).scalars().all()
    offenders = [name for name in columns if BANNED.search(name)]
    assert offenders == []
    assert not any("user_agent" in name or name in {"ua", "ip"} for name in columns)


def test_event_table_is_range_partitioned_by_occurred_at(engine):
    with engine.connect() as conn:
        kind = conn.execute(
            text("SELECT relkind FROM pg_class WHERE relname = 'site_analytics_event'")
        ).scalar_one()
        partitions = conn.execute(
            text(
                "SELECT count(*) FROM pg_inherits "
                "JOIN pg_class parent ON parent.oid = pg_inherits.inhparent "
                "WHERE parent.relname = 'site_analytics_event'"
            )
        ).scalar_one()
        key = conn.execute(
            text(
                "SELECT pg_get_partkeydef('site_analytics_event'::regclass)"
            )
        ).scalar_one()
    assert kind == "p"
    assert partitions >= 3
    assert key == "RANGE (occurred_at)"


def test_daily_table_has_site_day_unique_key(engine):
    with engine.connect() as conn:
        names = conn.execute(
            text(
                "SELECT conname FROM pg_constraint "
                "WHERE conrelid = 'site_analytics_daily'::regclass AND contype = 'u'"
            )
        ).scalars().all()
    assert "uq_site_analytics_daily_site_day" in names

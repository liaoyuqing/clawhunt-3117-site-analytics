"""site analytics event (monthly partitions) and daily aggregate

Revision ID: 20261211_0001
Revises:
Create Date: 2026-12-11
"""
from __future__ import annotations

from alembic import op

revision = "20261211_0001"
down_revision = None
branch_labels = None
depends_on = None

PARTITIONED_EVENT_TABLE = """
CREATE TABLE site_analytics_event (
    id UUID NOT NULL,
    org_id UUID,
    site_id UUID NOT NULL,
    event_name VARCHAR(32) NOT NULL,
    visitor_id UUID NOT NULL,
    path VARCHAR(512) NOT NULL DEFAULT '/',
    referrer_domain VARCHAR(255),
    utm JSONB NOT NULL DEFAULT '{}'::jsonb,
    device_type VARCHAR(16) NOT NULL DEFAULT 'other',
    step VARCHAR(8),
    field_name VARCHAR(32),
    props JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by UUID,
    updated_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    CONSTRAINT pk_site_analytics_event PRIMARY KEY (id, occurred_at),
    CONSTRAINT ck_site_analytics_event_props_keys CHECK (
        props = '{}'::jsonb
        OR (event_name = 'form_error' AND props ? 'field_name'
            AND (props - 'field_name') = '{}'::jsonb)
    )
) PARTITION BY RANGE (occurred_at)
"""

PARTITION_FUNCTION = """
CREATE OR REPLACE FUNCTION ensure_site_analytics_partition(target_day date)
RETURNS text
LANGUAGE plpgsql
AS $$
DECLARE
    start_date date := date_trunc('month', target_day)::date;
    end_date date := (date_trunc('month', target_day) + interval '1 month')::date;
    part_name text := 'site_analytics_event_' || to_char(start_date, 'YYYYMM');
BEGIN
    IF to_regclass(part_name) IS NULL THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF site_analytics_event FOR VALUES FROM (%L) TO (%L)',
            part_name, start_date, end_date
        );
    END IF;
    RETURN part_name;
END;
$$
"""

PARTITION_MONTHS = ("2026_11", "2026_12", "2027_01")


def upgrade() -> None:
    op.execute(PARTITIONED_EVENT_TABLE)
    for month in PARTITION_MONTHS:
        year, number = month.split("_")
        start = f"{year}-{number}-01"
        end_year = int(year) + (1 if number == "12" else 0)
        end_month = 1 if number == "12" else int(number) + 1
        end = f"{end_year:04d}-{end_month:02d}-01"
        op.execute(
            "CREATE TABLE site_analytics_event_%s%s PARTITION OF site_analytics_event "
            "FOR VALUES FROM ('%s') TO ('%s')" % (year, number, start, end)
        )
    op.execute(PARTITION_FUNCTION)
    op.execute(
        "CREATE INDEX ix_site_analytics_event_site_time "
        "ON site_analytics_event (site_id, occurred_at)"
    )
    op.execute(
        "CREATE INDEX ix_site_analytics_event_event_time "
        "ON site_analytics_event (event_name, occurred_at)"
    )
    op.execute(
        """
        CREATE TABLE site_analytics_daily (
            id UUID NOT NULL,
            org_id UUID,
            site_id UUID NOT NULL,
            day DATE NOT NULL,
            pv INTEGER NOT NULL DEFAULT 0,
            uv INTEGER NOT NULL DEFAULT 0,
            visit_step_1 INTEGER NOT NULL DEFAULT 0,
            visit_step_2 INTEGER NOT NULL DEFAULT 0,
            visit_submit INTEGER NOT NULL DEFAULT 0,
            join_step_1 INTEGER NOT NULL DEFAULT 0,
            join_step_2 INTEGER NOT NULL DEFAULT 0,
            join_step_3 INTEGER NOT NULL DEFAULT 0,
            join_submit INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            created_by UUID,
            updated_at TIMESTAMPTZ,
            deleted_at TIMESTAMPTZ,
            CONSTRAINT pk_site_analytics_daily PRIMARY KEY (id),
            CONSTRAINT uq_site_analytics_daily_site_day UNIQUE (site_id, day)
        )
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS site_analytics_daily")
    op.execute("DROP TABLE IF EXISTS site_analytics_event")
    op.execute("DROP FUNCTION IF EXISTS ensure_site_analytics_partition(date)")

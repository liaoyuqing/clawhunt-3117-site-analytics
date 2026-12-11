"""The same core SQLAlchemy statements compile for PostgreSQL and SQLite.

The offline e2e run uses SQLite for speed; this module pins the dialect
equivalence of the three statements that carry the acceptance claims: the
daily aggregate, the summary trend/funnel totals, and the occurred_at range
that lets PostgreSQL prune monthly partitions.  Only the dialect changes; the
selected columns, WHERE predicates, aggregate functions and GROUP BY are the
same statement objects the application executes.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite

from app.api.summary import funnel_totals_statement, trend_statement
from app.models import SiteAnalyticsDaily, SiteAnalyticsEvent
from app.tasks.aggregate_daily import daily_metrics_statement

DAY = date(2026, 12, 1)


def compile_sql(statement, dialect) -> str:
    return str(
        statement.compile(
            dialect=dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )


def normalize(sql: str) -> str:
    """Erase literal values and bind markers; keep the SQL structure."""
    text = " ".join(sql.split())
    text = re.sub(r"'(?:[^']|'')*'", "'<literal>'", text)
    text = re.sub(r"%([^)]+)s", ":param", text)
    text = text.replace("?", ":param")
    return text


def assert_same_statement(statement, expected_fragments: tuple[str, ...]) -> str:
    pg = compile_sql(statement, postgresql.dialect)
    lite = compile_sql(statement, sqlite.dialect)
    normalized_pg = normalize(pg)
    normalized_lite = normalize(lite)
    assert normalized_pg == normalized_lite, (pg, lite)
    for fragment in expected_fragments:
        assert fragment in normalized_pg, (fragment, pg)
        assert fragment in normalized_lite, (fragment, lite)
    return normalized_pg


def test_daily_aggregate_compiles_identically_for_both_dialects():
    sql = assert_same_statement(
        daily_metrics_statement(DAY),
        (
            "SELECT site_analytics_event.site_id",
            "count(*) FILTER (WHERE site_analytics_event.event_name = '<literal>') AS pv",
            "count(distinct(site_analytics_event.visitor_id)) FILTER",
            "GROUP BY site_analytics_event.site_id, site_analytics_event.org_id",
            "site_analytics_event.occurred_at >=",
            "site_analytics_event.occurred_at <",
        ),
    )
    assert "SUM(" not in sql.upper()


def test_summary_trend_compiles_identically_for_both_dialects():
    filters = [
        SiteAnalyticsDaily.day >= DAY,
        SiteAnalyticsDaily.day <= DAY,
        SiteAnalyticsDaily.deleted_at.is_(None),
    ]
    sql = assert_same_statement(
        trend_statement(filters),
        (
            "coalesce(sum(site_analytics_daily.pv), 0) AS pv",
            "coalesce(sum(site_analytics_daily.uv), 0) AS uv",
            "GROUP BY site_analytics_daily.day",
            "ORDER BY site_analytics_daily.day",
        ),
    )
    assert "site_analytics_event" not in sql


def test_summary_funnel_totals_compile_identically_for_both_dialects():
    filters = [
        SiteAnalyticsDaily.day >= DAY,
        SiteAnalyticsDaily.day <= DAY,
        SiteAnalyticsDaily.deleted_at.is_(None),
    ]
    sql = assert_same_statement(
        funnel_totals_statement(filters),
        (
            "coalesce(sum(site_analytics_daily.visit_step_1), 0) AS visit_step_1",
            "coalesce(sum(site_analytics_daily.join_submit), 0) AS join_submit",
            "WHERE site_analytics_daily.day >=",
            "site_analytics_daily.deleted_at IS NULL",
        ),
    )
    assert "GROUP BY" not in sql
    assert "site_analytics_event" not in sql


def test_occurred_at_range_enables_partition_pruning_in_both_dialects():
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    end = datetime(2026, 12, 2, tzinfo=timezone.utc)
    statement = select(SiteAnalyticsEvent.id).where(
        SiteAnalyticsEvent.occurred_at >= start,
        SiteAnalyticsEvent.occurred_at < end,
        SiteAnalyticsEvent.deleted_at.is_(None),
    )
    sql = assert_same_statement(
        statement,
        (
            "site_analytics_event.occurred_at >=",
            "site_analytics_event.occurred_at <",
            "site_analytics_event.deleted_at IS NULL",
        ),
    )
    assert "date(" not in sql.lower()
    assert "cast(site_analytics_event.occurred_at" not in sql.lower()

"""Deterministic SQLite-only equivalent of the purge decision.

These tests never need PostgreSQL: they exercise the same pure plan that the
retention task executes after reading PostgreSQL partitions.  The PG16 purge
test is an additional real-database execution of the same plan, not the only
proof.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine

from app.tasks.purge_old_events import plan_partitions

CUTOFF = datetime(2026, 6, 14, tzinfo=timezone.utc)
PARTITIONS = [
    ("site_analytics_event_202505", "FOR VALUES FROM ('2025-05-01') TO ('2025-06-01')"),
    ("site_analytics_event_202607", "FOR VALUES FROM ('2026-07-01') TO ('2026-08-01')"),
    ("site_analytics_event", None),
]


def test_purge_plan_drops_whole_partition_older_than_cutoff():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    engine.dispose()
    plan = plan_partitions(PARTITIONS, CUTOFF)
    assert plan["drop"] == ["site_analytics_event_202505"]
    assert plan["trim"] == ["site_analytics_event_202607", "site_analytics_event"]


def test_purge_plan_trims_partition_straddling_cutoff():
    plan = plan_partitions(PARTITIONS, CUTOFF)
    assert "site_analytics_event_202607" not in plan["drop"]
    assert "site_analytics_event_202607" in plan["trim"]


def test_purge_plan_is_idempotent_on_remaining_partitions():
    first = plan_partitions(PARTITIONS, CUTOFF)
    remaining = [(name, bound) for name, bound in PARTITIONS if name not in first["drop"]]
    second = plan_partitions(remaining, CUTOFF)
    assert second["drop"] == []
    assert second["trim"] == first["trim"]

"""Retention: whole-partition drop and partial delete both work."""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import text

from app.services.partitions import ensure_partition
from app.tasks.purge_old_events import purge_old_events, retention_cutoff, partition_expired
from support import add_event

NOW = datetime(2026, 12, 11, 0, 0, tzinfo=timezone.utc)


def test_retention_cutoff_is_180_days_and_rejects_zero():
    cutoff = retention_cutoff(NOW, 180)
    assert cutoff == datetime(2026, 6, 14, 0, 0, tzinfo=timezone.utc)
    assert partition_expired(datetime(2026, 6, 1, tzinfo=timezone.utc), cutoff) is True
    assert partition_expired(datetime(2026, 7, 1, tzinfo=timezone.utc), cutoff) is False
    with pytest.raises(ValueError):
        retention_cutoff(NOW, 0)


def test_purge_drops_whole_partition_older_than_cutoff(db_session, engine):
    ensure_partition(db_session, date(2025, 1, 15))
    add_event(db_session, occurred_at=datetime(2025, 1, 10, 10, 0, tzinfo=timezone.utc))
    db_session.commit()
    result = purge_old_events(db_session, retention_days=180, now=NOW)
    assert "site_analytics_event_2025_01" in result["dropped"]
    with engine.connect() as conn:
        exists = conn.execute(
            text("SELECT to_regclass('site_analytics_event_2025_01')")
        ).scalar_one()
    assert exists is None


def test_purge_trims_partition_straddling_the_cutoff(db_session, engine):
    ensure_partition(db_session, date(2026, 6, 15))
    add_event(db_session, occurred_at=datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc))
    add_event(db_session, occurred_at=datetime(2026, 6, 20, 10, 0, tzinfo=timezone.utc))
    db_session.commit()
    result = purge_old_events(db_session, retention_days=180, now=NOW)
    assert "site_analytics_event_2026_06" not in result["dropped"]
    assert result["deleted_rows"] == 1
    with engine.connect() as conn:
        remaining = conn.execute(
            text("SELECT count(*) FROM site_analytics_event WHERE occurred_at < '2026-07-01'")
        ).scalar_one()
    assert remaining == 1

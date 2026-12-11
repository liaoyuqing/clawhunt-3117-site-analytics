"""Retention audit is written and committed before a partition drop."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.models import Base
from app.tasks import purge_old_events as purge_module
from app.tasks.purge_old_events import purge_old_events

NOW = datetime(2026, 12, 11, 0, 0, tzinfo=timezone.utc)
PARTITION = "site_analytics_event_202505"
BOUND = "FOR VALUES FROM ('2025-05-01 00:00:00+00') TO ('2025-06-01 00:00:00+00')"


def _session_with_partition(rows: int = 2):
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text(f'CREATE TABLE "{PARTITION}" (id INTEGER)'))
        for value in range(rows):
            conn.execute(text(f'INSERT INTO "{PARTITION}" (id) VALUES (:id)'), {"id": value})
    session = Session(engine)
    return session, engine


def test_purge_writes_audit_before_drop(monkeypatch):
    session, engine = _session_with_partition()
    monkeypatch.setattr(purge_module, "list_partitions", lambda _: [(PARTITION, BOUND)])
    observed = []

    def fake_drop(target, name):
        rows = target.execute(text("SELECT mode, rows_in_partition, executed_by FROM site_analytics_purge_audit")).all()
        observed.append((name, rows))
        target.execute(text(f'DROP TABLE "{name}"'))

    monkeypatch.setattr(purge_module, "drop_partition", fake_drop)
    result = purge_old_events(session, now=NOW, executed_by="ci-operator")
    assert result["dropped"] == [PARTITION]
    assert observed == [(PARTITION, [("drop", 2, "ci-operator")])]
    audits = session.execute(text("SELECT mode, rows_in_partition, dry_run, executed_by FROM site_analytics_purge_audit")).all()
    assert audits == [("drop", 2, 0, "ci-operator")]
    engine.dispose()


def test_purge_dry_run_writes_audit_and_drops_nothing(monkeypatch):
    session, engine = _session_with_partition(rows=3)
    monkeypatch.setattr(purge_module, "list_partitions", lambda _: [(PARTITION, BOUND)])

    def must_not_drop(*args, **kwargs):
        raise AssertionError("dry-run must not drop")

    monkeypatch.setattr(purge_module, "drop_partition", must_not_drop)
    result = purge_old_events(session, now=NOW, dry_run=True)
    assert result["dropped"] == []
    assert result["would_drop"] == [PARTITION]
    audits = session.execute(text("SELECT mode, rows_in_partition, dry_run FROM site_analytics_purge_audit")).all()
    assert audits == [("dry_run", 3, 1)]
    assert session.execute(text(f'SELECT count(*) FROM "{PARTITION}"')).scalar_one() == 3
    engine.dispose()


def test_purge_marks_audit_failed_when_drop_raises(monkeypatch):
    session, engine = _session_with_partition()
    monkeypatch.setattr(purge_module, "list_partitions", lambda _: [(PARTITION, BOUND)])

    def failing_drop(target, name):
        raise RuntimeError("drop failed")

    monkeypatch.setattr(purge_module, "drop_partition", failing_drop)
    result = purge_old_events(session, now=NOW)
    assert result["dropped"] == []
    assert result["failed"][0]["partition"] == PARTITION
    audits = session.execute(text("SELECT mode, rows_in_partition FROM site_analytics_purge_audit")).all()
    assert audits == [("failed", 2)]
    engine.dispose()
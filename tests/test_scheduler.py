"""Daily aggregate scheduler and the admin catch-up endpoint."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

import app.scheduler as scheduler_module
from app.config import Settings
from app.scheduler import DAILY_JOB_ID, aggregate_for_day, build_scheduler
from app.tasks.aggregate_daily import aggregate_day
from support import USER_HEADERS, add_event

DAY = date(2026, 12, 1)
NOON = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
ADMIN = {**USER_HEADERS, "X-Roles": "admin", "X-Sites": "*"}


def test_scheduler_registers_daily_aggregation_job():
    scheduler = build_scheduler(Settings(aggregation_enabled=True))
    job = scheduler.get_job(DAILY_JOB_ID)
    assert job is not None
    fields = {field.name: str(field) for field in job.trigger.fields}
    assert fields["hour"] == "0"
    assert fields["minute"] == "5"
    zone = getattr(job.trigger.timezone, "zone", str(job.trigger.timezone))
    assert zone in {"UTC", "Etc/UTC"}


def test_scheduler_disabled_by_env():
    scheduler = build_scheduler(Settings(aggregation_enabled=False))
    assert scheduler.get_job(DAILY_JOB_ID) is None


def test_aggregate_endpoint_is_idempotent(client, db_session, engine):
    add_event(db_session, occurred_at=NOON)
    db_session.commit()
    first = client.post("/api/site-admin/aggregate?day=2026-12-01", headers=ADMIN)
    second = client.post("/api/site-admin/aggregate?day=2026-12-01", headers=ADMIN)
    assert first.status_code == 200
    assert second.status_code == 200
    assert first.json() == {"day": "2026-12-01", "rows": 1}
    assert second.json() == first.json()
    with engine.connect() as conn:
        count = conn.execute(text("SELECT count(*) FROM site_analytics_daily")).scalar_one()
    assert count == 1


def test_aggregate_job_matches_cli_output(monkeypatch, db_session, engine):
    add_event(db_session, occurred_at=NOON)
    db_session.commit()
    with Session(engine) as session:
        aggregate_day(session, DAY)
    with engine.connect() as conn:
        before = conn.execute(text(
            "SELECT pv, uv, visit_step_1 FROM site_analytics_daily "
            "WHERE day = :day"
        ), {"day": DAY}).one()
    monkeypatch.setattr(scheduler_module, "get_engine", lambda: engine)
    rows = aggregate_for_day(DAY)
    with engine.connect() as conn:
        after = conn.execute(text(
            "SELECT pv, uv, visit_step_1 FROM site_analytics_daily "
            "WHERE day = :day"
        ), {"day": DAY}).one()
        count = conn.execute(text("SELECT count(*) FROM site_analytics_daily")).scalar_one()
    assert rows == 1
    assert after == before
    assert count == 1

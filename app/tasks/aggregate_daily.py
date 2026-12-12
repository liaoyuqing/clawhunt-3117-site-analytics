"""Daily aggregation into site_analytics_daily (idempotent upsert).

PV is the number of page_view rows; UV is the number of distinct visitors that
produced at least one page_view.  Both metrics therefore come from the same
event type, so a day can never report more unique visitors than page views.
The two funnels count visit_step / join_step rows by step and never share a
denominator with PV/UV.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.models import SiteAnalyticsDaily, SiteAnalyticsEvent


def daily_metrics_statement(day: date):
    """The exact aggregate statement; tests compile it for both dialects."""
    start = datetime.combine(day, time.min, tzinfo=timezone.utc)
    end = start + timedelta(days=1)
    event = SiteAnalyticsEvent
    page_view = event.event_name == "page_view"
    visit = event.event_name == "visit_step"
    join = event.event_name == "join_step"
    return (
        select(
            event.site_id,
            event.org_id,
            func.count().filter(page_view).label("pv"),
            func.count(func.distinct(event.visitor_id)).filter(page_view).label("uv"),
            func.count().filter(visit, event.step == "1").label("visit_step_1"),
            func.count().filter(visit, event.step == "2").label("visit_step_2"),
            func.count().filter(visit, event.step == "submit").label("visit_submit"),
            func.count().filter(join, event.step == "1").label("join_step_1"),
            func.count().filter(join, event.step == "2").label("join_step_2"),
            func.count().filter(join, event.step == "3").label("join_step_3"),
            func.count().filter(join, event.step == "submit").label("join_submit"),
        )
        .where(event.occurred_at >= start, event.occurred_at < end, event.deleted_at.is_(None))
        .group_by(event.site_id, event.org_id)
    )


def daily_metrics(session: Session, day: date) -> list:
    """Return one row per site with PV, UV and both funnels for a UTC day."""
    return session.execute(daily_metrics_statement(day)).all()


def daily_row_id(site_id, day: date) -> uuid.UUID:
    """Stable UUID for one (site, UTC day), independent of run time."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"site-analytics:{site_id}:{day}")


def _upsert(session: Session, values: dict):
    """Build the idempotent upsert for the session dialect."""
    dialect = session.get_bind().dialect.name
    insert = sqlite_insert if dialect == "sqlite" else pg_insert
    statement = insert(SiteAnalyticsDaily).values(**values)
    updates = {key: getattr(statement.excluded, key) for key in values if key != "id"}
    updates["updated_at"] = func.now()
    return statement.on_conflict_do_update(
        index_elements=[SiteAnalyticsDaily.site_id, SiteAnalyticsDaily.day],
        set_=updates,
    )


def aggregate_day(session: Session, day: date) -> int:
    """Aggregate one UTC day per site; running twice keeps one row per site."""
    rows = daily_metrics(session, day)
    for row in rows:
        values = {
            "id": daily_row_id(row.site_id, day),
            "org_id": row.org_id,
            "site_id": row.site_id,
            "day": day,
            "pv": row.pv,
            "uv": row.uv,
            "visit_step_1": row.visit_step_1,
            "visit_step_2": row.visit_step_2,
            "visit_submit": row.visit_submit,
            "join_step_1": row.join_step_1,
            "join_step_2": row.join_step_2,
            "join_step_3": row.join_step_3,
            "join_submit": row.join_submit,
        }
        session.execute(_upsert(session, values))
    session.commit()
    return len(rows)

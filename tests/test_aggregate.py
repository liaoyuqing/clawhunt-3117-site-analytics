"""Daily aggregation counts and idempotency."""
from __future__ import annotations

import uuid
from datetime import date, datetime, timezone

from sqlalchemy import func, select

from app.models import SiteAnalyticsDaily
from app.tasks.aggregate_daily import aggregate_day, daily_row_id
from support import SITE_A, add_event

DAY = date(2026, 12, 1)
NOON = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _seed(session) -> None:
    add_event(session, visitor_id="v1", occurred_at=NOON)
    add_event(session, visitor_id="v1", occurred_at=NOON)
    add_event(session, visitor_id="v2", occurred_at=NOON)
    for step in ("1", "1", "2", "submit"):
        add_event(session, event_name="visit_step", step=step, visitor_id="v1", occurred_at=NOON)
    for step in ("1", "2", "3", "submit"):
        add_event(session, event_name="join_step", step=step, visitor_id="v1", occurred_at=NOON)
    session.commit()


def test_aggregate_day_counts(db_session):
    _seed(db_session)
    assert aggregate_day(db_session, DAY) == 1
    row = db_session.execute(select(SiteAnalyticsDaily)).scalar_one()
    assert row.site_id == SITE_A
    assert (row.pv, row.uv) == (3, 2)
    assert (row.visit_step_1, row.visit_step_2, row.visit_submit) == (2, 1, 1)
    assert (row.join_step_1, row.join_step_2, row.join_step_3, row.join_submit) == (1, 1, 1, 1)


def test_uv_counts_only_page_view_visitors(db_session):
    add_event(db_session, visitor_id="a", occurred_at=NOON)
    add_event(db_session, visitor_id="a", occurred_at=NOON, path="/pricing")
    add_event(db_session, visitor_id="b", event_name="cta_click", occurred_at=NOON)
    add_event(db_session, visitor_id="c", event_name="visit_step", step="1", occurred_at=NOON)
    db_session.commit()
    assert aggregate_day(db_session, DAY) == 1
    row = db_session.execute(select(SiteAnalyticsDaily)).scalar_one()
    assert row.pv == 2
    assert row.uv == 1
    assert row.visit_step_1 == 1
    assert row.join_step_1 == 0


def test_aggregate_is_idempotent(db_session):
    _seed(db_session)
    aggregate_day(db_session, DAY)
    aggregate_day(db_session, DAY)
    count = db_session.execute(select(func.count()).select_from(SiteAnalyticsDaily)).scalar_one()
    row = db_session.execute(select(SiteAnalyticsDaily)).scalar_one()
    assert count == 1
    assert (row.pv, row.uv) == (3, 2)


def test_aggregate_day_id_is_deterministic_uuid5(db_session):
    _seed(db_session)
    aggregate_day(db_session, DAY)
    first = db_session.execute(select(SiteAnalyticsDaily)).scalar_one()
    aggregate_day(db_session, DAY)
    second = db_session.execute(select(SiteAnalyticsDaily)).scalar_one()
    expected = uuid.uuid5(uuid.NAMESPACE_URL, f"site-analytics:{SITE_A}:{DAY}")
    assert first.id == expected
    assert second.id == expected


def test_aggregate_day_is_idempotent_on_conflict(db_session):
    _seed(db_session)
    aggregate_day(db_session, DAY)
    aggregate_day(db_session, DAY)
    count = db_session.execute(select(func.count()).select_from(SiteAnalyticsDaily)).scalar_one()
    assert count == 1


def test_aggregate_day_conflict_key_is_site_and_day():
    constraints = {
        item.name: item for item in SiteAnalyticsDaily.__table__.constraints
    }
    unique = constraints["uq_site_analytics_daily_site_day"]
    assert {column.name for column in unique.columns} == {"site_id", "day"}

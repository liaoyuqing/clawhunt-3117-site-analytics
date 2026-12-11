"""AC4: seeded events produce exact trend and funnel counts."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import select

from app.models import SiteAnalyticsDaily
from app.tasks.aggregate_daily import aggregate_day
from support import SITE_A, SITE_B, USER_HEADERS, add_event

DAY1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
DAY2 = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)


def _seed(session) -> None:
    add_event(session, visitor_id="v1", occurred_at=DAY1)
    add_event(session, visitor_id="v2", occurred_at=DAY1)
    add_event(session, visitor_id="v1", occurred_at=DAY1, path="/pricing")
    add_event(session, event_name="visit_step", step="1", visitor_id="v1", occurred_at=DAY1)
    add_event(session, event_name="visit_step", step="1", visitor_id="v2", occurred_at=DAY1)
    add_event(session, event_name="visit_step", step="2", visitor_id="v1", occurred_at=DAY1)
    add_event(session, event_name="visit_step", step="submit", visitor_id="v1", occurred_at=DAY1)
    for step in ("1", "2", "3", "submit"):
        add_event(session, event_name="join_step", step=step, visitor_id="v1", occurred_at=DAY1)
    add_event(session, visitor_id="v1", occurred_at=DAY2)
    add_event(session, event_name="visit_step", step="1", visitor_id="v1", occurred_at=DAY2)
    for index in range(4):
        add_event(session, site_id=SITE_B, visitor_id=f"b{index}", occurred_at=DAY1)
    add_event(session, site_id=SITE_B, event_name="visit_step", step="1", visitor_id="b1", occurred_at=DAY1)
    session.commit()
    aggregate_day(session, date(2026, 12, 1))
    aggregate_day(session, date(2026, 12, 2))


def test_summary_trend_and_funnels_match_seed(client, db_session):
    _seed(db_session)
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-02"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["trend"] == [
        {"day": "2026-12-01", "pv": 3, "uv": 2},
        {"day": "2026-12-02", "pv": 1, "uv": 1},
    ]
    assert payload["funnels"]["visit"] == [
        {"step": "1", "count": 3},
        {"step": "2", "count": 1},
        {"step": "submit", "count": 1},
    ]
    assert payload["funnels"]["join"] == [
        {"step": "1", "count": 1},
        {"step": "2", "count": 1},
        {"step": "3", "count": 1},
        {"step": "submit", "count": 1},
    ]


def test_trend_uv_counts_only_page_view_visitors(client, db_session):
    add_event(db_session, visitor_id="a", occurred_at=DAY1)
    add_event(db_session, visitor_id="a", occurred_at=DAY1, path="/pricing")
    add_event(db_session, visitor_id="b", event_name="cta_click", occurred_at=DAY1)
    add_event(db_session, visitor_id="c", event_name="visit_step", step="1", occurred_at=DAY1)
    db_session.commit()
    aggregate_day(db_session, date(2026, 12, 1))
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-01"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["trend"] == [{"day": "2026-12-01", "pv": 2, "uv": 1}]
    assert payload["funnels"]["visit"][0] == {"step": "1", "count": 1}


def test_summary_filters_by_site_scope(client, db_session):
    _seed(db_session)
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-01"},
        headers={**USER_HEADERS, "X-Sites": str(SITE_B)},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["trend"] == [{"day": "2026-12-01", "pv": 4, "uv": 4}]
    assert payload["funnels"]["visit"][0] == {"step": "1", "count": 1}


def test_summary_fills_empty_days(client):
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-03"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 200
    assert [item["day"] for item in response.json()["trend"]] == [
        "2026-12-01",
        "2026-12-02",
        "2026-12-03",
    ]


def test_summary_rejects_inverted_range(client):
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-05", "to": "2026-12-01"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 422


def test_summary_rejects_range_over_366_days(client):
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2025-01-01", "to": "2026-12-01"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 422


def test_summary_requires_analytics_role(client):
    no_user = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-02"},
    )
    assert no_user.status_code == 401
    wrong_role = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-02"},
        headers={**USER_HEADERS, "X-Roles": "viewer"},
    )
    assert wrong_role.status_code == 403
    no_scope = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-02"},
        headers={**USER_HEADERS, "X-Sites": ""},
    )
    assert no_scope.status_code == 403


def test_summary_matches_the_daily_row_it_reads(client, db_session):
    _seed(db_session)
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-02"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 200
    payload = response.json()
    rows = {
        row.day: row
        for row in db_session.execute(
            select(SiteAnalyticsDaily).where(SiteAnalyticsDaily.site_id == SITE_A)
        ).scalars().all()
    }
    day1 = rows[date(2026, 12, 1)]
    day2 = rows[date(2026, 12, 2)]
    assert payload["trend"] == [
        {"day": "2026-12-01", "pv": day1.pv, "uv": day1.uv},
        {"day": "2026-12-02", "pv": day2.pv, "uv": day2.uv},
    ]
    assert payload["funnels"]["visit"] == [
        {"step": "1", "count": day1.visit_step_1 + day2.visit_step_1},
        {"step": "2", "count": day1.visit_step_2 + day2.visit_step_2},
        {"step": "submit", "count": day1.visit_submit + day2.visit_submit},
    ]
    assert payload["funnels"]["join"] == [
        {"step": "1", "count": day1.join_step_1 + day2.join_step_1},
        {"step": "2", "count": day1.join_step_2 + day2.join_step_2},
        {"step": "3", "count": day1.join_step_3 + day2.join_step_3},
        {"step": "submit", "count": day1.join_submit + day2.join_submit},
    ]


def test_summary_ignores_events_newer_than_the_last_aggregate(client, db_session):
    _seed(db_session)
    add_event(db_session, visitor_id="late", occurred_at=DAY1, path="/late")
    db_session.commit()
    response = client.get(
        "/api/site-admin/analytics/summary",
        params={"from": "2026-12-01", "to": "2026-12-01"},
        headers=USER_HEADERS,
    )
    assert response.status_code == 200
    assert response.json()["trend"] == [{"day": "2026-12-01", "pv": 3, "uv": 2}]

"""Admin summary endpoint with a local IAM stub.

S2-IAM integration point: replace get_principal() with token introspection and
scope resolution.  The stub reads X-User-Id / X-Roles / X-Sites headers.

PV and UV use the same source as the daily aggregate: PV counts page_view rows
and UV counts the distinct visitors behind those rows.  The visit and join
funnels count visit_step / join_step rows by step, so they are never mixed into
the page-view metrics.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import SiteAnalyticsEvent

router = APIRouter(prefix="/api/site-admin/analytics", tags=["site-admin"])

ALLOWED_ROLES = frozenset({"analytics:read", "admin"})
VISIT_ORDER = ("1", "2", "submit")
JOIN_ORDER = ("1", "2", "3", "submit")


@dataclass(frozen=True)
class Principal:
    user_id: str
    roles: frozenset[str]
    site_ids: frozenset[UUID] | None


def _parse_sites(raw: str | None) -> frozenset[UUID] | None:
    text = (raw or "").strip()
    if text == "*":
        return None
    parts = [part.strip() for part in text.split(",") if part.strip()]
    if not parts:
        raise HTTPException(status_code=403, detail="no site scope")
    try:
        return frozenset(UUID(part) for part in parts)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="invalid site scope") from exc


def get_principal(
    x_user_id: str | None = Header(default=None, alias="X-User-Id"),
    x_roles: str | None = Header(default=None, alias="X-Roles"),
    x_sites: str | None = Header(default=None, alias="X-Sites"),
) -> Principal:
    """IAM stub: production replaces this with S2-IAM introspection."""
    if not x_user_id:
        raise HTTPException(status_code=401, detail="missing X-User-Id")
    roles = frozenset(part.strip() for part in (x_roles or "").split(",") if part.strip())
    if not roles & ALLOWED_ROLES:
        raise HTTPException(status_code=403, detail="analytics:read role required")
    return Principal(user_id=x_user_id, roles=roles, site_ids=_parse_sites(x_sites))


def _day_bucket(session: Session):
    """UTC day bucket; SQLite has no timezone() so it groups on date() instead."""
    column = SiteAnalyticsEvent.occurred_at
    if session.get_bind().dialect.name == "sqlite":
        return func.date(column).label("day")
    return cast(func.timezone("UTC", column), Date).label("day")


def _as_date(value) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def build_summary(
    session: Session,
    date_from: date,
    date_to: date,
    site_ids: frozenset[UUID] | None = None,
) -> dict:
    """Trend and funnels for a date range; callable without the HTTP layer."""
    start = datetime.combine(date_from, time.min, tzinfo=timezone.utc)
    end = datetime.combine(date_to + timedelta(days=1), time.min, tzinfo=timezone.utc)
    filters = [
        SiteAnalyticsEvent.occurred_at >= start,
        SiteAnalyticsEvent.occurred_at < end,
        SiteAnalyticsEvent.deleted_at.is_(None),
    ]
    if site_ids is not None:
        filters.append(SiteAnalyticsEvent.site_id.in_(site_ids))
    page_view = SiteAnalyticsEvent.event_name == "page_view"
    day_col = _day_bucket(session)
    trend_rows = session.execute(
        select(
            day_col,
            func.count().filter(page_view).label("pv"),
            func.count(func.distinct(SiteAnalyticsEvent.visitor_id)).filter(page_view).label("uv"),
        )
        .where(*filters)
        .group_by(day_col)
        .order_by(day_col)
    ).all()
    trend_map = {_as_date(row.day): {"pv": int(row.pv), "uv": int(row.uv)} for row in trend_rows}
    trend = []
    cursor = date_from
    while cursor <= date_to:
        values = trend_map.get(cursor, {"pv": 0, "uv": 0})
        trend.append({"day": cursor.isoformat(), "pv": values["pv"], "uv": values["uv"]})
        cursor += timedelta(days=1)
    funnels = {
        "visit": _funnel(session, filters, "visit_step", VISIT_ORDER),
        "join": _funnel(session, filters, "join_step", JOIN_ORDER),
    }
    return {"trend": trend, "funnels": funnels}


@router.get("/summary")
def analytics_summary(
    date_from: date = Query(alias="from"),
    date_to: date = Query(alias="to"),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict:
    if date_from > date_to:
        raise HTTPException(status_code=422, detail="from must be on or before to")
    if (date_to - date_from).days > 366:
        raise HTTPException(status_code=422, detail="range must not exceed 366 days")
    return build_summary(session, date_from, date_to, principal.site_ids)


def _funnel(session: Session, filters: list, event_name: str, order: tuple[str, ...]) -> list[dict]:
    rows = session.execute(
        select(SiteAnalyticsEvent.step, func.count().label("count"))
        .where(*filters, SiteAnalyticsEvent.event_name == event_name)
        .group_by(SiteAnalyticsEvent.step)
    ).all()
    counts = {row.step: int(row.count) for row in rows if row.step in order}
    return [{"step": step, "count": counts.get(step, 0)} for step in order]

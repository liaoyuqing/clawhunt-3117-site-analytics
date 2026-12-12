"""Admin summary endpoint with a local IAM stub.

S2-IAM integration point: replace get_principal() with token introspection and
scope resolution.  The stub reads X-User-Id / X-Roles / X-Sites headers.

The endpoint reads site_analytics_daily only: the APScheduler daily job is the
primary writer of PV, UV and the two funnel counters, with the admin catch-up
endpoint and CLI as idempotent fallbacks.  A missing aggregate row shows zero
until one of those runs.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session
from app.models import SiteAnalyticsDaily

router = APIRouter(prefix="/api/site-admin/analytics", tags=["site-admin"])

ALLOWED_ROLES = frozenset({"analytics:read", "admin"})
VISIT_ORDER = ("1", "2", "submit")
JOIN_ORDER = ("1", "2", "3", "submit")
VISIT_COLUMNS = {"1": "visit_step_1", "2": "visit_step_2", "submit": "visit_submit"}
JOIN_COLUMNS = {
    "1": "join_step_1",
    "2": "join_step_2",
    "3": "join_step_3",
    "submit": "join_submit",
}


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
    if (get_settings().iam_mode or "stub").strip().lower() == "remote":
        raise HTTPException(
            status_code=501,
            detail="S2-IAM adapter is not implemented; replace app.deps.iam_stub.resolve_context",
        )
    if not x_user_id:
        raise HTTPException(status_code=401, detail="missing X-User-Id")
    roles = frozenset(part.strip() for part in (x_roles or "").split(",") if part.strip())
    if not roles & ALLOWED_ROLES:
        raise HTTPException(status_code=403, detail="analytics:read role required")
    return Principal(user_id=x_user_id, roles=roles, site_ids=_parse_sites(x_sites))


def _as_date(value) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value)[:10])


def _filters(date_from: date, date_to: date, site_ids: frozenset[UUID] | None) -> list:
    filters = [
        SiteAnalyticsDaily.day >= date_from,
        SiteAnalyticsDaily.day <= date_to,
        SiteAnalyticsDaily.deleted_at.is_(None),
    ]
    if site_ids is not None:
        filters.append(SiteAnalyticsDaily.site_id.in_(site_ids))
    return filters


def trend_statement(filters: list):
    """The exact daily trend statement; tests compile it for both dialects."""
    return (
        select(
            SiteAnalyticsDaily.day,
            func.coalesce(func.sum(SiteAnalyticsDaily.pv), 0).label("pv"),
            func.coalesce(func.sum(SiteAnalyticsDaily.uv), 0).label("uv"),
        )
        .where(*filters)
        .group_by(SiteAnalyticsDaily.day)
        .order_by(SiteAnalyticsDaily.day)
    )


def funnel_totals_statement(filters: list):
    """The exact funnel totals statement; tests compile it for both dialects."""
    return select(
        func.coalesce(func.sum(SiteAnalyticsDaily.visit_step_1), 0).label("visit_step_1"),
        func.coalesce(func.sum(SiteAnalyticsDaily.visit_step_2), 0).label("visit_step_2"),
        func.coalesce(func.sum(SiteAnalyticsDaily.visit_submit), 0).label("visit_submit"),
        func.coalesce(func.sum(SiteAnalyticsDaily.join_step_1), 0).label("join_step_1"),
        func.coalesce(func.sum(SiteAnalyticsDaily.join_step_2), 0).label("join_step_2"),
        func.coalesce(func.sum(SiteAnalyticsDaily.join_step_3), 0).label("join_step_3"),
        func.coalesce(func.sum(SiteAnalyticsDaily.join_submit), 0).label("join_submit"),
    ).where(*filters)


def _funnel(totals, order: tuple[str, ...], columns: dict[str, str]) -> list[dict]:
    return [
        {"step": step, "count": int(getattr(totals, columns[step]))}
        for step in order
    ]


def build_summary(
    session: Session,
    date_from: date,
    date_to: date,
    site_ids: frozenset[UUID] | None = None,
) -> dict:
    """Trend and funnels from site_analytics_daily, never from raw events."""
    filters = _filters(date_from, date_to, site_ids)
    trend_rows = session.execute(trend_statement(filters)).all()
    trend_map = {
        _as_date(row.day): {"pv": int(row.pv), "uv": int(row.uv)}
        for row in trend_rows
    }
    trend = []
    cursor = date_from
    while cursor <= date_to:
        values = trend_map.get(cursor, {"pv": 0, "uv": 0})
        trend.append({"day": cursor.isoformat(), "pv": values["pv"], "uv": values["uv"]})
        cursor += timedelta(days=1)

    totals = session.execute(funnel_totals_statement(filters)).one()
    funnels = {
        "visit": _funnel(totals, VISIT_ORDER, VISIT_COLUMNS),
        "join": _funnel(totals, JOIN_ORDER, JOIN_COLUMNS),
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

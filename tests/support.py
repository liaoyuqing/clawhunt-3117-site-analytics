"""Shared fixtures constants and event factory for the test suite."""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.models import SiteAnalyticsEvent

SITE_A = UUID("11111111-1111-4111-8111-111111111111")
SITE_B = UUID("22222222-2222-4222-8222-222222222222")
ORIGIN = {"Origin": "https://site.example.com"}
USER_HEADERS = {
    "X-User-Id": "user-1",
    "X-Roles": "analytics:read",
    "X-Sites": str(SITE_A),
}


def add_event(
    session,
    *,
    site_id=SITE_A,
    event_name="page_view",
    visitor_id="visitor-1",
    occurred_at=None,
    step=None,
    path="/",
    field_name=None,
    props=None,
    org_id=None,
    deleted_at=None,
) -> SiteAnalyticsEvent:
    row = SiteAnalyticsEvent(
        id=uuid4(),
        site_id=site_id,
        org_id=org_id,
        event_name=event_name,
        visitor_id=visitor_id,
        path=path,
        referrer_domain=None,
        utm={},
        device_type="desktop",
        step=step,
        field_name=field_name,
        props=props or {},
        occurred_at=occurred_at or datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
        deleted_at=deleted_at,
    )
    session.add(row)
    return row

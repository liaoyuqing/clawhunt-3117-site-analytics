"""Event whitelist, sanitisation and field truncation.

Only the five whitelisted events are persisted.  Free-form properties are
reduced to a small allowlist; form_error never keeps a field value.
"""
from __future__ import annotations

from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

from app.models import SiteAnalyticsEvent

ALLOWED_EVENTS = frozenset(
    {"page_view", "cta_click", "visit_step", "join_step", "form_error"}
)
VISIT_STEPS = frozenset({"1", "2", "submit"})
JOIN_STEPS = frozenset({"1", "2", "3", "submit"})
FORM_FIELDS = frozenset(
    {"name", "company", "phone", "email", "industry", "budget", "intent", "slot", "message"}
)
DEVICE_TYPES = frozenset({"desktop", "mobile", "tablet", "other"})
UTM_KEYS = ("source", "medium", "campaign", "content", "term")
MAX_PATH = 512
MAX_DOMAIN = 255
MAX_UTM = 128
MAX_PROP = 64


def truncate(value: object, limit: int) -> str:
    text = "" if value is None else str(value)
    return text[:limit]


def clean_path(value: object) -> str:
    parsed = urlsplit(truncate(value, MAX_PATH * 2))
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path[:MAX_PATH]


def referrer_domain(value: object) -> str | None:
    raw = truncate(value, 2048).strip()
    if not raw:
        return None
    parsed = urlsplit(raw if "//" in raw else "//" + raw)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return None
    return host[:MAX_DOMAIN]


def clean_utm(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, str] = {}
    for key in UTM_KEYS:
        item = value.get(key)
        if item is None:
            continue
        text = truncate(item, MAX_UTM).strip()
        if text:
            result[key] = text
    return result


def clean_device(value: object) -> str:
    text = truncate(value, 16).lower()
    return text if text in DEVICE_TYPES else "other"


def clean_props(event_name: str, props: object) -> dict[str, str]:
    data = props if isinstance(props, dict) else {}
    if event_name == "cta_click":
        text = truncate(data.get("cta", data.get("label")), MAX_PROP).strip()
        return {"cta": text} if text else {}
    return {}


def normalize_event(
    payload: dict,
    *,
    site_id: UUID,
    org_id: UUID | None,
    visitor: str,
    occurred_at: datetime,
) -> SiteAnalyticsEvent | None:
    """Build an ORM row, or return None when the event is not acceptable."""
    name = truncate(payload.get("event"), 64)
    if name not in ALLOWED_EVENTS:
        return None
    raw_props = payload.get("props")
    props = raw_props if isinstance(raw_props, dict) else {}
    step: str | None = None
    field_name: str | None = None
    if name == "visit_step":
        step = truncate(props.get("step"), 16).lower()
        if step not in VISIT_STEPS:
            return None
    elif name == "join_step":
        step = truncate(props.get("step"), 16).lower()
        if step not in JOIN_STEPS:
            return None
    elif name == "form_error":
        field_name = truncate(props.get("field"), 32).lower()
        if field_name not in FORM_FIELDS:
            return None
        props = {}  # field values are never stored
    return SiteAnalyticsEvent(
        site_id=site_id,
        org_id=org_id,
        event_name=name,
        visitor_id=visitor,
        path=clean_path(payload.get("path")),
        referrer_domain=referrer_domain(payload.get("referrer")),
        utm=clean_utm(payload.get("utm")),
        device_type=clean_device(payload.get("device")),
        step=step,
        field_name=field_name,
        props=clean_props(name, props),
        occurred_at=occurred_at,
    )

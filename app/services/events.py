"""Event whitelist, sanitisation and field truncation.

Only the five whitelisted events are persisted.  Free-form properties are
reduced to a small allowlist; form_error never keeps a field value.
"""
from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import urlsplit
from uuid import UUID

from app.models import SiteAnalyticsEvent

TRACK_EVENTS = frozenset(
    {"page_view", "cta_click", "visit_step", "join_step", "form_error"}
)
# Backwards-compatible alias used by the older collector tests and docs.
ALLOWED_EVENTS = TRACK_EVENTS
VISIT_STEPS = frozenset({"1", "2", "submit"})
JOIN_STEPS = frozenset({"1", "2", "3", "submit"})
FORM_FIELDS = frozenset(
    {"name", "company", "phone", "email", "industry", "budget", "intent", "slot", "message"}
)
DEVICE_TYPES = frozenset({"desktop", "mobile", "tablet", "other"})
UTM_KEYS = ("source", "medium", "campaign", "content", "term")
UTM_ALIASES = {
    "source": "source",
    "medium": "medium",
    "campaign": "campaign",
    "content": "content",
    "term": "term",
    "utm_source": "source",
    "utm_medium": "medium",
    "utm_campaign": "campaign",
    "utm_content": "content",
    "utm_term": "term",
}
UTM_VALUE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HOSTNAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
MAX_PATH = 512
MAX_DOMAIN = 255
MAX_UTM = 64
MAX_PROP = 64


def truncate(value: object, limit: int) -> str:
    text = "" if value is None else str(value)
    return text[:limit]


class PathError(ValueError):
    """An event path is not an absolute pathname."""


def sanitize_path(value: object) -> str | None:
    """Reduce a browser path to its pathname; never store query or fragment.

    urlsplit separates the query string and fragment *without* decoding the
    remaining percent escapes, so /a?token=... becomes /a and a secret in the
    query string can never reach site_analytics_event.path.  Empty strings,
    absolute URLs and values that do not start with / are rejected (None);
    the collector answers 422 for those.
    """
    if not isinstance(value, str) or not value:
        return None
    if _has_control(value):
        return None
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme or parts.netloc:
        return None
    path = parts.path or "/"
    if not path.startswith("/"):
        return None
    path = re.sub(r"/{2,}", "/", path)
    if any(segment in {".", ".."} for segment in path.split("/")):
        return None
    return path[:MAX_PATH]


def _has_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def referrer_domain(
    value: object, allowed_domains: frozenset[str] | None = None
) -> str | None:
    """Store only the host of a valid http(s) or bare-domain referrer.

    Path, query, fragment, userinfo and port are discarded by parsing; IP
    literals, control characters and malformed hosts are rejected.  When an
    allowlist is supplied, an unlisted host is dropped as well.
    """
    raw = truncate(value, 2048).strip()
    if not raw or _has_control(raw):
        return None
    candidate = raw
    if "://" not in candidate and not candidate.startswith("//"):
        candidate = "//" + candidate
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        return None
    host = (parsed.hostname or "").lower().strip(".")
    if not host or ":" in host or IPV4.match(host):
        return None
    if not HOSTNAME.match(host):
        return None
    if allowed_domains is not None and host not in allowed_domains:
        return None
    return host[:MAX_DOMAIN]


def clean_utm(value: object, dropped: dict[str, int] | None = None) -> dict[str, str]:
    """Keep only allowlisted utm keys whose values are short safe tokens.

    The long ``utm_source`` form and its short ``source`` form both map to
    the stored key; unknown keys are ignored.  Values may contain letters,
    digits, dot, dash and underscore, are truncated to 64 characters, and any
    control character or other symbol causes the value to be dropped.
    """
    if not isinstance(value, dict):
        return {}
    result: dict[str, str] = {}
    for raw_key, item in value.items():
        canonical = UTM_ALIASES.get(str(raw_key).strip().lower())
        if canonical is None or item is None:
            continue
        text = truncate(item, MAX_UTM * 4).strip()
        if _has_control(text):
            if dropped is not None:
                dropped["utm"] = dropped.get("utm", 0) + 1
            continue
        text = text[:MAX_UTM]
        if text and UTM_VALUE.match(text):
            result[canonical] = text
        elif text and dropped is not None:
            dropped["utm"] = dropped.get("utm", 0) + 1
    return result


def clean_device(value: object) -> str:
    text = truncate(value, 16).lower()
    return text if text in DEVICE_TYPES else "other"


class PropsError(ValueError):
    """A props object contains a key or value outside the closed schema."""


PROPS_KEYS = {
    "page_view": frozenset(),
    "cta_click": frozenset({"cta", "label"}),
    "visit_step": frozenset({"step"}),
    "join_step": frozenset({"step"}),
    "form_error": frozenset({"field", "field_name"}),
}


def clean_props(event_name: str, props: object) -> dict[str, str]:
    """Only form_error has a stored prop, and it is the field name only."""
    if event_name == "form_error":
        data = props if isinstance(props, dict) else {}
        field = truncate(data.get("field_name"), 32).lower()
        return {"field_name": field} if field else {}
    return {}


def validate_whitelisted_event(payload: object) -> tuple[str, str | None, str | None, dict] | None:
    """Pure whitelist/props check, independent of origin and referrer.

    The collector runs this before its CSRF origin guard, so whether an event
    is acceptable depends only on the event name and its small props table; a
    non-whitelisted event is rejected even when the origin is valid.  Returns
    ``(name, step, field_name, props)`` or ``None`` when the event is invalid.
    """
    if not isinstance(payload, dict):
        return None
    name = truncate(payload.get("event"), 64)
    if name not in TRACK_EVENTS:
        return None
    if payload.get("path") is not None and sanitize_path(payload.get("path")) is None:
        raise PathError("path must be an absolute pathname without a query string")
    raw_props = payload.get("props")
    props = raw_props if isinstance(raw_props, dict) else {}
    unknown = set(props) - PROPS_KEYS.get(name, frozenset())
    if unknown:
        raise PropsError("unsupported props keys: " + ",".join(sorted(unknown)))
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
        field_name = truncate(props.get("field", props.get("field_name")), 32).lower()
        if field_name not in FORM_FIELDS:
            raise PropsError("field is not in the form field whitelist")
        props = {"field_name": field_name}
    return name, step, field_name, clean_props(name, props)


def normalize_event(
    payload: dict,
    *,
    site_id: UUID,
    org_id: UUID | None,
    visitor: str,
    occurred_at: datetime,
    allowed_domains: frozenset[str] | None = None,
    dropped: dict[str, int] | None = None,
) -> SiteAnalyticsEvent | None:
    """Build an ORM row, or return None when the event is not acceptable."""
    shape = validate_whitelisted_event(payload)
    if shape is None:
        return None
    name, step, field_name, props = shape
    domain = referrer_domain(payload.get("referrer"), allowed_domains)
    if domain is None and payload.get("referrer") and dropped is not None:
        dropped["referrer"] = dropped.get("referrer", 0) + 1
    return SiteAnalyticsEvent(
        site_id=site_id,
        org_id=org_id,
        event_name=name,
        visitor_id=visitor,
        path=sanitize_path(payload.get("path")) or "/",
        referrer_domain=domain,
        utm=clean_utm(payload.get("utm"), dropped),
        device_type=clean_device(payload.get("device")),
        step=step,
        field_name=field_name,
        props=clean_props(name, props),
        occurred_at=occurred_at,
    )

"""Public event collection endpoint."""
from __future__ import annotations

import logging
from datetime import datetime

from fastapi import APIRouter, Body, Depends, Header, Request, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session
from app.services.events import normalize_event
from app.services.privacy import privacy_opt_out
from app.services.partitions import ensure_partition
from app.services.request_guard import (
    UnregisteredSite,
    origin_is_allowed,
    request_origin,
    request_site_id,
)
from app.services.visitor import (
    SaltStore,
    SaltStoreError,
    get_salt_store,
    visitor_id,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/site", tags=["collect"])


def _server_now(session: Session) -> datetime:
    """Authoritative UTC clock from PostgreSQL, not the process clock."""
    return session.execute(text("SELECT now()")).scalar_one()


@router.post("/collect", status_code=204)
def collect_events(
    request: Request,
    payload: dict | list[dict] = Body(...),
    session: Session = Depends(get_session),
    salt_store: SaltStore = Depends(get_salt_store),
    x_site_id: str | None = Header(default=None, alias="X-Site-Id"),
) -> Response:
    """Store whitelisted browser events; 204 for drops, 400/403 for guards."""
    if privacy_opt_out(request.headers):
        # The browser signal is advisory only: the collector enforces it
        # server-side before reading the body, and never logs the header.
        return Response(status_code=204, headers={"X-Analytics-Skipped": "privacy"})
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        if int(content_length) > get_settings().collect_max_body_bytes:
            return Response(status_code=204)
    settings = get_settings()
    try:
        site_id = request_site_id(x_site_id, settings)
    except UnregisteredSite:
        logger.warning("collect rejected an unregistered site")
        return Response(status_code=400)
    origin = request_origin(request.headers.get("origin"), request.headers.get("referer"))
    if not origin_is_allowed(origin, settings):
        logger.warning("collect rejected an unlisted origin")
        return Response(status_code=403)
    items = payload if isinstance(payload, list) else [payload]
    limited = items[: settings.collect_max_batch]
    now = _server_now(session)
    try:
        salt = salt_store.get_or_create(now.date())
    except SaltStoreError:
        # Fail closed: never derive or reuse a fallback salt when Redis is down.
        logger.warning("collect could not obtain the daily salt from Redis")
        return Response(status_code=503, headers={"Retry-After": "1"})
    ip_value = request.client.host if request.client else ""
    ua_value = request.headers.get("user-agent", "")
    # X-Forwarded-For is deliberately ignored: the visitor hash uses only the
    # direct peer address, so a spoofed header cannot merge or split visitors.
    visitor = visitor_id(ip_value, ua_value, salt)
    ensure_partition(session, now.date())
    stored = 0
    for item in limited:
        if not isinstance(item, dict):
            continue
        row = normalize_event(
            item,
            site_id=site_id,
            org_id=None,
            visitor=visitor,
            occurred_at=now,
        )
        if row is None:
            continue
        session.add(row)
        stored += 1
    if stored:
        session.commit()
    logger.info("collect stored=%s received=%s", stored, len(limited))
    return Response(status_code=204)
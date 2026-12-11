"""Public event collection endpoint."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Header, Request, Response
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session
from app.services.events import normalize_event
from app.services.partitions import ensure_partition
from app.services.visitor import SaltStore, get_salt_store, mask, visitor_id

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/site", tags=["collect"])


def _privacy_signal(headers) -> bool:
    return headers.get("sec-gpc") == "1" or headers.get("dnt") == "1"


def _request_site_id(site_header: str | None) -> UUID:
    if site_header:
        try:
            return UUID(site_header)
        except ValueError:
            logger.warning("invalid X-Site-Id header value=%s", mask(site_header))
    return get_settings().site_default_id


@router.post("/collect", status_code=204)
def collect_events(
    request: Request,
    payload: dict | list[dict] = Body(...),
    session: Session = Depends(get_session),
    salt_store: SaltStore = Depends(get_salt_store),
    x_site_id: str | None = Header(default=None, alias="X-Site-Id"),
) -> Response:
    """Store whitelisted browser events; always answers 204 to the beacon."""
    if _privacy_signal(request.headers):
        return Response(status_code=204)
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        if int(content_length) > get_settings().collect_max_body_bytes:
            return Response(status_code=204)
    items = payload if isinstance(payload, list) else [payload]
    limited = items[: get_settings().collect_max_batch]
    now = datetime.now(timezone.utc)
    salt = salt_store.get_or_create(now.date())
    ip_value = request.client.host if request.client else ""
    ua_value = request.headers.get("user-agent", "")
    visitor = visitor_id(ip_value, ua_value, salt)
    site_id = _request_site_id(x_site_id)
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

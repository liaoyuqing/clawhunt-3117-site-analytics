"""Public event collection endpoint."""
from __future__ import annotations

import logging
import json
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_session
from app.deps.iam_stub import resolve_context
from app.services.events import (
    PathError,
    PropsError,
    normalize_event,
    validate_whitelisted_event,
)
from app.services.privacy import privacy_opt_out
from app.services.partitions import ensure_partition
from app.services.request_guard import (
    UnregisteredSite,
    origin_allowlist,
    request_is_allowed,
)
from app.services.visitor import (
    SaltStore,
    SaltStoreError,
    get_salt_store,
    trusted_client_ip,
    visitor_id,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/site", tags=["collect"])


def _server_now(session: Session) -> datetime:
    """Authoritative UTC clock from PostgreSQL, not the process clock."""
    return session.execute(text("SELECT now()")).scalar_one()


def referrer_allowlist(settings: Settings) -> frozenset[str]:
    """Hostnames from ALLOWED_ORIGINS, used to vet stored referrers."""
    hosts: set[str] = set()
    for origin in origin_allowlist(settings):
        parsed = urlsplit(origin)
        if parsed.hostname:
            hosts.add(parsed.hostname.lower())
    return frozenset(hosts)


@router.post("/collect", status_code=204)
def collect_events(
    request: Request,
    payload: object = Body(default=None),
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
        context = resolve_context(request, settings, site_header=x_site_id)
    except NotImplementedError:
        # S2-IAM is a declared dependency.  Until the real adapter is wired in,
        # remote mode fails closed instead of silently trusting a local header.
        logger.warning("collect rejected because the S2-IAM adapter is not implemented")
        return Response(status_code=501)
    except UnregisteredSite:
        logger.warning("collect rejected an unregistered site")
        return Response(status_code=400)
    except ValueError:
        logger.warning("collect rejected a malformed identity header")
        return Response(status_code=400)
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        # The browser uses text/plain for the keepalive fetch to avoid a
        # CORS preflight; the body is still JSON.
        try:
            payload = json.loads(payload)
        except ValueError:
            return Response(status_code=400)
    if not isinstance(payload, (dict, list)):
        return Response(status_code=400)
    items = payload if isinstance(payload, list) else [payload]
    limited = items[: settings.collect_max_batch]
    # Whitelist and props are a pure lookup: decide them before the CSRF
    # origin guard, so a non-whitelisted event is rejected even from a valid
    # origin and can never reach the salt store or the unit of work.
    for item in limited:
        try:
            shape = validate_whitelisted_event(item)
        except PropsError as exc:
            logger.warning("collect rejected props: %s", exc)
            return Response(status_code=422)
        except PathError as exc:
            logger.warning("collect rejected path: %s", exc)
            return Response(status_code=422)
        if shape is None:
            logger.warning("collect rejected a non-whitelisted event")
            return Response(status_code=400)
    if not request_is_allowed(request, settings):
        logger.warning("collect rejected an untrusted origin")
        return Response(status_code=403)
    now = _server_now(session)
    try:
        salt = salt_store.get_or_create(now.date())
    except SaltStoreError:
        # Fail closed: never derive or reuse a fallback salt when Redis is down.
        # The JSON body names the cause so an operator (and the test suite) can
        # tell a salt outage apart from an origin rejection.
        logger.warning("collect could not obtain the daily salt from Redis")
        return JSONResponse(
            status_code=503,
            content={
                "detail": {
                    "code": "salt_unavailable",
                    "message": "the daily visitor salt could not be read from Redis",
                }
            },
            headers={"Retry-After": "1"},
        )
    peer_ip = request.client.host if request.client else ""
    ip_value = trusted_client_ip(
        peer_ip, request.headers.get("x-forwarded-for"), settings
    )
    if not ip_value:
        logger.info("collect ip_invalid=1")
    ua_value = request.headers.get("user-agent", "")
    # X-Forwarded-For is deliberately ignored: the visitor hash uses only the
    # direct peer address, so a spoofed header cannot merge or split visitors.
    visitor = visitor_id(ip_value, ua_value, salt)
    ensure_partition(session, now.date())
    dropped = {"events": 0, "referrer": 0, "utm": 0}
    stored = 0
    allowed_domains = referrer_allowlist(settings)
    for item in limited:
        if not isinstance(item, dict):
            dropped["events"] += 1
            continue
        row = normalize_event(
            item,
            site_id=context.site_id,
            org_id=context.org_id,
            visitor=visitor,
            occurred_at=now,
            allowed_domains=allowed_domains,
            dropped=dropped,
        )
        if row is None:
            dropped["events"] += 1
            continue
        row.created_by = context.agent_id
        session.add(row)
        stored += 1
    if stored:
        session.commit()
    logger.info(
        "collect stored=%s received=%s dropped_events=%s referrer_dropped=%s utm_dropped=%s",
        stored,
        len(limited),
        dropped["events"],
        dropped["referrer"],
        dropped["utm"],
    )
    return Response(status_code=204)

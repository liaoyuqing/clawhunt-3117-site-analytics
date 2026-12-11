"""Local S2-IAM adapter used when the real identity service is unavailable.

This is the documented integration seam for S2-IAM.  The default
``IAM_MODE=stub`` path reads local debug headers only and performs no network
I/O, so the collector can be developed and reviewed without S2-IAM running.
Setting ``IAM_MODE=remote`` makes the adapter fail closed with
``NotImplementedError``; the collector turns that into HTTP 501 until a real
token introspection client is installed here.

Expected S2-IAM response fields: ``org_id``, ``site_id`` and ``agent_id``
(all UUIDs), plus the caller role check used by the admin summary endpoint.
Never log a token, an authorization header, or any raw identity header.
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from fastapi import Request

from app.config import Settings, get_settings
from app.services.request_guard import request_site_id

ZERO_UUID = UUID(int=0)


@dataclass(frozen=True)
class SiteContext:
    """Identity resolved for one collection request."""

    org_id: UUID
    site_id: UUID
    agent_id: UUID


def _uuid_header(request: Request, name: str, default: UUID) -> UUID:
    raw = (request.headers.get(name) or "").strip()
    if not raw:
        return default
    try:
        return UUID(raw)
    except ValueError as exc:
        raise ValueError(f"malformed {name}") from exc


def resolve_context(
    request: Request,
    settings: Settings | None = None,
    site_header: str | None = None,
) -> SiteContext:
    """Resolve the request identity, or fail closed in remote mode."""
    settings = settings or get_settings()
    mode = (settings.iam_mode or "stub").strip().lower()
    if mode == "remote":
        raise NotImplementedError(
            "S2-IAM integration point: replace app.deps.iam_stub.resolve_context "
            "with a token-introspection call returning org_id, site_id, agent_id"
        )
    if mode != "stub":
        raise ValueError("IAM_MODE must be stub or remote")
    if site_header is None:
        site_header = request.headers.get("X-Debug-Site-Id") or request.headers.get(
            "X-Site-Id"
        )
    site_id = request_site_id(site_header, settings)
    org_id = _uuid_header(request, "X-Debug-Org-Id", ZERO_UUID)
    agent_id = _uuid_header(request, "X-Debug-Agent-Id", ZERO_UUID)
    return SiteContext(org_id=org_id, site_id=site_id, agent_id=agent_id)

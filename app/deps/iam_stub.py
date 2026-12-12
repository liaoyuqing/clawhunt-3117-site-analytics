"""Local S2-IAM adapter used when the real identity service is unavailable.

This is the documented integration seam for S2-IAM.  The default
``IAM_MODE=stub`` path returns a fixed deployment default and never reads a
client-supplied identity header.  It performs no network I/O, so the collector
can be developed locally, but it is not a production identity source.
Setting ``IAM_MODE=remote`` makes the adapter fail closed with
``NotImplementedError``; the collector turns that into HTTP 501 until a real
token introspection client is installed here.

Expected S2-IAM response fields: ``org_id``, ``site_id`` and ``agent_id``,
plus the caller role check used by the admin summary endpoint.  Never log a
token, an authorization header, or any raw identity header.
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from app.config import Settings, get_settings

ZERO_UUID = UUID(int=0)


@dataclass(frozen=True)
class SiteContext:
    """Identity resolved for one collection request."""

    org_id: UUID
    site_id: UUID
    agent_id: UUID | None


def resolve_context(
    request: object | None = None,
    settings: Settings | None = None,
    site_header: str | None = None,
) -> SiteContext:
    """Return the fixed default identity, or fail closed in remote mode.

    ``request`` and ``site_header`` are kept only as signature compatibility
    for existing callers; neither is used to derive identity.
    """
    settings = settings or get_settings()
    mode = (settings.iam_mode or "stub").strip().lower()
    if mode == "remote":
        raise NotImplementedError(
            "S2-IAM integration point: replace app.deps.iam_stub.resolve_context "
            "with a token-introspection call returning org_id, site_id, agent_id"
        )
    if mode != "stub":
        raise ValueError("IAM_MODE must be stub or remote")
    return SiteContext(
        org_id=settings.site_default_org,
        site_id=settings.site_default_id,
        agent_id=None,
    )

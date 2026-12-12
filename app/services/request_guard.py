"""Guards for the unauthenticated collection endpoint.

The collector runs on a public origin, so two independent checks decide
whether a request may write rows:

* the site id (explicit X-Site-Id or the default) must be registered in the
  deployment configuration;
* an origin taken from Origin or Referer must appear in the configured
  allowlist.  When the browser stripped both headers, the request needs
  Sec-Fetch-Site: same-origin or same-site together with a fetch/beacon
  Sec-Fetch-Mode; anything else is rejected (fail closed).

There is no cookie, token or double-submit check: the collector never issues
or reads a cookie, so a hostile subdomain cannot satisfy the guard by setting
one.  ALLOW_MISSING_ORIGIN remains a local-only opt-out for strict referrer
policies.  Neither check reads the client address or the user agent, so the
visitor hash keeps its existing semantics.
"""
from __future__ import annotations

from urllib.parse import urlsplit
from uuid import UUID

from app.config import Settings


class UnregisteredSite(ValueError):
    """The header names a site that the deployment does not own."""


def registered_sites(settings: Settings) -> frozenset[UUID]:
    """All site ids the deployment accepts, always including the default."""
    values = {settings.site_default_id}
    for part in (settings.registered_site_ids or "").split(","):
        text = part.strip()
        if text:
            values.add(UUID(text))
    return frozenset(values)


def request_site_id(header: str | None, settings: Settings) -> UUID:
    """Return a registered site id; raise for malformed or unknown values."""
    if not header or not header.strip():
        return settings.site_default_id
    try:
        candidate = UUID(header.strip())
    except ValueError as exc:
        raise UnregisteredSite("malformed X-Site-Id") from exc
    if candidate not in registered_sites(settings):
        raise UnregisteredSite("site id is not registered")
    return candidate


def normalize_origin(value: str | None) -> str | None:
    """Reduce an Origin or Referer value to scheme://host[:port]."""
    raw = (value or "").strip()
    if not raw:
        return None
    if raw.lower() == "null":
        return "null"
    parsed = urlsplit(raw if "//" in raw else "//" + raw)
    if not parsed.scheme or not parsed.hostname:
        return None
    port = parsed.port
    if (parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80):
        port = None
    suffix = f":{port}" if port else ""
    return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}{suffix}"


def request_origin(origin: str | None, referer: str | None) -> str | None:
    """Origin wins over Referer; None means the browser stripped both."""
    return normalize_origin(origin) or normalize_origin(referer)


def origin_allowlist(settings: Settings) -> frozenset[str]:
    return frozenset(
        origin
        for origin in (
            normalize_origin(part)
            for part in (settings.allowed_origins or "").split(",")
            if part.strip()
        )
        if origin
    )


def origin_is_allowed(origin: str | None, settings: Settings) -> bool:
    """Fail closed on missing headers unless the deployment opts out."""
    if origin is None:
        return missing_origin_allowed(settings)
    return origin in origin_allowlist(settings)


def missing_origin_allowed(settings: Settings) -> bool:
    """The opt-out is local-only; production can never disable the guard."""
    return bool(settings.allow_missing_origin) and settings.app_env in {"test", "dev"}


# Fetch metadata replaces the former cookie double-submit.  The collector
# issues no cookie at all, so a sibling subdomain cannot plant one.
FETCH_SITE_VALUES = frozenset({"same-origin", "same-site"})
FETCH_MODE_VALUES = frozenset({"cors", "no-cors"})


def fetch_metadata_allows(headers) -> bool:
    """Fetch/beacon metadata accepted when the browser stripped Origin.

    same-site covers subdomains of one registrable site; cross-site and an
    absent header are rejected.  No cookie is consulted.
    """
    site = (headers.get("sec-fetch-site") or "").strip().lower()
    mode = (headers.get("sec-fetch-mode") or "").strip().lower()
    return site in FETCH_SITE_VALUES and mode in FETCH_MODE_VALUES


def request_is_allowed(request, settings: Settings) -> bool:
    """Origin allowlist, with fetch metadata as the only header-less fallback."""
    origin = request_origin(request.headers.get("origin"), request.headers.get("referer"))
    if origin is not None:
        # A present but unlisted Origin is never rescued by fetch metadata.
        return origin in origin_allowlist(settings)
    if missing_origin_allowed(settings):
        return True
    return fetch_metadata_allows(request.headers)

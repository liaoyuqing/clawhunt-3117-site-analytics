"""Guards for the unauthenticated collection endpoint.

The collector runs on a public origin, so two independent checks decide
whether a request may write rows:

* the site id (explicit ``X-Site-Id`` or the default) must be registered in
  the deployment configuration;
* an origin taken from ``Origin`` or ``Referer`` must appear in the
  configured allowlist.  A request with neither header is rejected by default
  (fail closed); a deployment that accepts privacy extensions and strict
  referrer policies can set ``ALLOW_MISSING_ORIGIN=true`` explicitly.  A
  request without an origin still needs a registered site id.

Neither check reads the client address or the user agent, so the visitor
hash keeps its existing semantics.
"""
from __future__ import annotations

import hmac
import re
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


CSRF_COOKIE = "site_csrf"
CSRF_HEADER = "x-csrf-token"
CSRF_TOKEN = re.compile(r"^[0-9a-f]{64}$")


def fetch_metadata_allows(headers) -> bool:
    """Same-origin fetch/beacon metadata accepted when Origin is absent."""
    site = (headers.get("sec-fetch-site") or "").strip().lower()
    mode = (headers.get("sec-fetch-mode") or "").strip().lower()
    return site in {"same-origin", "same-site"} and mode in {"cors", "no-cors"}


def csrf_double_submit(request) -> bool:
    """Accept equal, random 32-byte token in cookie and request header."""
    cookies = getattr(request, "cookies", {}) or {}
    cookie = (cookies.get(CSRF_COOKIE) or "").strip().lower()
    header = (request.headers.get(CSRF_HEADER) or "").strip().lower()
    return (
        bool(cookie and header)
        and CSRF_TOKEN.fullmatch(cookie) is not None
        and hmac.compare_digest(cookie, header)
    )


def request_is_allowed(request, settings: Settings) -> bool:
    """Origin allowlist, with explicit same-origin/CSRF fallbacks."""
    origin = request_origin(request.headers.get("origin"), request.headers.get("referer"))
    if origin is not None:
        # A present but unlisted Origin is never rescued by fetch metadata.
        return origin in origin_allowlist(settings)
    if missing_origin_allowed(settings):
        return True
    return fetch_metadata_allows(request.headers) or csrf_double_submit(request)

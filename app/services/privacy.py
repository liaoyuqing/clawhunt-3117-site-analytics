"""Server-side DNT/GPC enforcement for the public collector.

The browser may honour Do Not Track or Global Privacy Control, but a privacy
extension can be bypassed or a client can forge the header.  The collector
therefore checks the headers itself before reading the body or touching the
database; a truthy value in either header is enough to drop the request.
"""
from __future__ import annotations

from collections.abc import Mapping


TRUTHY_PRIVACY_VALUES = frozenset({"1", "true"})


def _values(headers: Mapping[str, str], name: str) -> list[str]:
    getlist = getattr(headers, "getlist", None)
    if callable(getlist):
        return list(getlist(name))
    return [value for key, value in headers.items() if str(key).lower() == name]


def privacy_opt_out(headers: Mapping[str, str]) -> bool:
    """True for DNT/Sec-GPC values 1 or true, regardless of case or spaces."""
    for name in ("dnt", "sec-gpc"):
        for value in _values(headers, name):
            if value is not None and str(value).strip().lower() in TRUTHY_PRIVACY_VALUES:
                return True
    return False

"""Offline (no PostgreSQL) checks for the origin and fetch-metadata guard.

The collector issues no cookie, so these cases exercise request_is_allowed
directly; the database-backed end-to-end cases live in test_origin_guard.py.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.config import get_settings
from app.services.request_guard import request_is_allowed


def _request(**headers: str) -> SimpleNamespace:
    return SimpleNamespace(headers={key.replace("_", "-"): value for key, value in headers.items()})


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"origin": "https://site.example.com"}, True),
        ({"origin": "https://evil.example"}, False),
        ({"origin": "https://evil.site.example.com"}, False),
        ({}, False),
        ({"sec_fetch_site": "same-origin", "sec_fetch_mode": "cors"}, True),
        ({"sec_fetch_site": "same-origin", "sec_fetch_mode": "navigate"}, False),
        ({"sec_fetch_site": "cross-site", "sec_fetch_mode": "cors"}, False),
        ({"cookie": "site_csrf=" + "a" * 64, "x_csrf_token": "a" * 64}, False),
    ],
)
def test_request_is_allowed_without_a_database(headers, expected):
    assert request_is_allowed(_request(**headers), get_settings()) is expected


def test_cookie_and_token_never_rescue_a_missing_origin():
    request = _request(cookie="site_csrf=" + "a" * 64, x_csrf_token="a" * 64)
    assert request_is_allowed(request, get_settings()) is False

"""Context-anchored secret redaction without eating analytics identifiers."""
from __future__ import annotations

import logging
import re
import sys
from datetime import datetime, timezone
from uuid import UUID

from app.config import Settings
from app.logging_redaction import (
    SECRET_RE,
    RedactClientAddresses,
    redact,
)
from app.services.events import normalize_event
from app.services.request_guard import origin_is_allowed, request_site_id

HEX = "1234567890abcdef1234567890abcdef"
SITE = UUID("11111111-1111-4111-8111-111111111111")


def test_bare_hex_id_and_utm_content_are_preserved():
    text = f"/join?id={HEX}&utm_content={HEX}"
    assert redact(text) == text
    assert SECRET_RE.search(HEX) is None


def test_context_anchored_credentials_are_redacted():
    jwt = "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10
    cases = [
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("key=sk-" + "a" * 24, "sk-" + "a" * 24),
        ("key=ghp_" + "b" * 24, "ghp_" + "b" * 24),
        ("id=cph_" + HEX, "cph_" + HEX),
        ("aws=AKIA" + "A" * 16, "AKIA" + "A" * 16),
        ("jwt=" + jwt, jwt),
        ("password" + "=" + "hunter2hunter2", "hunter2hunter2"),
        ("https://x.test/cb?access_token=" + HEX, HEX),
        ("https://x.test/cb?token=abcdef123456", "abcdef123456"),
        ("api_key" + "=" + "abcdef123456", "abcdef123456"),
    ]
    for raw, secret in cases:
        out = redact("log " + raw)
        assert secret not in out, raw
        assert "[secret]" in out, raw


def test_secret_filter_redacts_message_and_traceback():
    token = "sk-" + "z" * 24
    record = logging.LogRecord(
        "test", logging.ERROR, __file__, 1, "request failed token=%s", (token,), None
    )
    assert RedactClientAddresses().filter(record) is True
    assert token not in record.getMessage()
    assert "[secret]" in record.getMessage()

    trace = logging.LogRecord("test", logging.ERROR, __file__, 1, "boom", (), None)
    try:
        raise RuntimeError("Authorization: Bearer " + token)
    except RuntimeError:
        trace.exc_info = sys.exc_info()
    assert RedactClientAddresses().filter(trace) is True
    assert token not in trace.exc_text
    assert "[secret]" in trace.exc_text


def test_redaction_does_not_change_guard_or_normalize_event():
    settings = Settings(allowed_origins="https://site.example.com")
    assert request_site_id(str(SITE), settings) == SITE
    assert origin_is_allowed("https://site.example.com", settings)

    row = normalize_event(
        {
            "event": "page_view",
            "path": f"/join?id={HEX}",
            "referrer": f"https://site.example.com/a?utm_content={HEX}&id={HEX}",
            "utm": {"utm_content": HEX},
        },
        site_id=SITE,
        org_id=None,
        visitor="a" * 32,
        occurred_at=datetime(2026, 12, 12, tzinfo=timezone.utc),
        allowed_domains=frozenset({"site.example.com"}),
    )
    assert row is not None
    assert row.path == "/join"
    assert row.referrer_domain == "site.example.com"
    assert row.utm == {"content": HEX}
    logged = redact(f"path=/join?id={HEX} utm_content={HEX} origin=https://site.example.com")
    assert HEX in logged


def test_legacy_length_only_hex_rule_would_have_misfired():
    legacy = re.compile(r"\b[0-9a-f]{24,64}\b")
    assert legacy.search(HEX) is not None
    assert SECRET_RE.search(HEX) is None
    assert redact(f"?id={HEX}") == f"?id={HEX}"

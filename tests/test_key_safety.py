"""The required envelope key never reaches logs or the event schema."""
from __future__ import annotations

from app.logging_redaction import redact
from app.models import SiteAnalyticsEvent


def test_key_never_appears_in_logs_or_schema():
    secret = "ab" * 32
    line = (
        "starting SALT_AT_REST_KEY=" + secret
        + " and SALT_AT_REST_KEY_PREVIOUS=" + secret
    )
    cleaned = redact(line)
    assert secret not in cleaned
    assert cleaned.count("[secret]") == 2

    columns = set(SiteAnalyticsEvent.__table__.columns.keys())
    assert "salt_at_rest_key" not in columns
    assert not any("key" in name for name in columns)

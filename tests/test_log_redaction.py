"""The collector never persists or logs the client address."""
from __future__ import annotations

import logging
import sys

from sqlalchemy import text

from app.logging_redaction import (
    REPLACEMENT,
    RedactClientAddresses,
    install_log_redaction,
    redact,
)
from support import ORIGIN

CLIENT_IP = "203.0.113.10"
FORWARDED_IP = "198.51.100.7"


def test_redact_hides_ipv4_and_forwarded_for_values():
    text = redact(f"client={CLIENT_IP} x-forwarded-for: {FORWARDED_IP}, 10.0.0.9")
    assert CLIENT_IP not in text
    assert FORWARDED_IP not in text
    assert "10.0.0.9" not in text
    assert REPLACEMENT in text


def test_filter_rewrites_percent_arguments_and_keeps_the_record():
    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1,
        "client=%s forwarded=%s", (CLIENT_IP, FORWARDED_IP), None,
    )
    assert RedactClientAddresses().filter(record) is True
    assert CLIENT_IP not in record.getMessage()
    assert FORWARDED_IP not in record.getMessage()


def test_app_installs_filter_on_application_and_uvicorn_loggers():
    install_log_redaction()
    for name in ("", "app", "uvicorn", "uvicorn.access", "uvicorn.error"):
        filters = logging.getLogger(name).filters
        assert any(isinstance(item, RedactClientAddresses) for item in filters), name


def test_filter_redacts_traceback_text():
    record = logging.LogRecord("test", logging.INFO, __file__, 1, "boom", (), None)
    try:
        raise RuntimeError(f"client={CLIENT_IP} x-forwarded-for: {FORWARDED_IP}")
    except RuntimeError:
        record.exc_info = sys.exc_info()
    assert RedactClientAddresses().filter(record) is True
    assert CLIENT_IP not in record.exc_text
    assert FORWARDED_IP not in record.exc_text
    assert REPLACEMENT in record.exc_text
def test_collect_does_not_store_or_log_the_forwarded_for(client, engine, caplog):
    with caplog.at_level(logging.INFO, logger="app.api.collect"):
        logging.getLogger("app.api.collect").info(
            "access client=%s xff=%s", CLIENT_IP, FORWARDED_IP
        )
        response = client.post(
            "/api/site/collect",
            headers={**ORIGIN, "X-Forwarded-For": CLIENT_IP},
            json={"event": "page_view"},
        )
    assert response.status_code == 204
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT visitor_id, path FROM site_analytics_event")
        ).one()
    assert CLIENT_IP not in row.visitor_id
    assert CLIENT_IP not in caplog.text
    assert FORWARDED_IP not in caplog.text

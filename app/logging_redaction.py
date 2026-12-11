"""Redact client addresses from log records.

The collector never logs the raw address, but uvicorn's access log and
exception traces can.  The filter is installed on the application and uvicorn
loggers at startup and rewrites IPv4/IPv6 literals and X-Forwarded-For values
before any handler formats them.
"""
from __future__ import annotations

import logging
import re
import traceback

REPLACEMENT = "[client-address]"
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_FORWARDED = re.compile(
    r"(x-forwarded-for\s*[:=]\s*)([^\s,]+(?:\s*,\s*[^\s]+)*)",
    re.IGNORECASE,
)

def redact(text: str) -> str:
    """Return the log text with every client address hidden."""
    text = _FORWARDED.sub(lambda match: match.group(1) + REPLACEMENT, text)
    text = _IPV4.sub(REPLACEMENT, text)
    text = _IPV6.sub(REPLACEMENT, text)
    return text

class RedactClientAddresses(logging.Filter):
    """Rewrite the message, % arguments and exception traceback before output."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            text = record.getMessage()
        except Exception:  # malformed % arguments must not hide the record
            text = str(record.msg)
        record.msg = redact(text)
        record.args = ()
        if record.exc_info:
            record.exc_text = redact("".join(traceback.format_exception(*record.exc_info)))
        return True

_TARGETS = ("", "app", "uvicorn", "uvicorn.access", "uvicorn.error")

def install_log_redaction() -> None:
    """Attach the filter once per target logger; safe to call repeatedly."""
    for name in _TARGETS:
        logger = logging.getLogger(name)
        if not any(isinstance(item, RedactClientAddresses) for item in logger.filters):
            logger.addFilter(RedactClientAddresses())

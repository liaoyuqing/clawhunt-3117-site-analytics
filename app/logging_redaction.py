"""Redact client addresses and context-anchored secrets from log records.

The collector never logs the raw address, but uvicorn's access log and
exception traces can.  The filter is installed on the application and uvicorn
loggers at startup and rewrites IPv4/IPv6 literals, X-Forwarded-For values and
recognisable credentials before any handler formats them.

Secret detection is deliberately context-anchored (Bearer, sk-/ghp_/cph_/
AKIA prefixes, JWTs, and password/token/api_key style assignments).  A bare
hex string is not treated as a secret: values such as ?id=<hex> and
utm_content=<hex> must survive logging so analytics parsing keeps working.
This redactor is only for free text that is about to reach a log handler or
an exception traceback; it is never applied to normalize_event() business
fields.
"""
from __future__ import annotations

import logging
import re
import traceback

REPLACEMENT = "[client-address]"
SECRET_REPLACEMENT = "[secret]"
SECRET_RE = re.compile(
    r"""(?ix)
    (?:
        (?<![A-Za-z0-9])Bearer\s+[A-Za-z0-9._~+/=-]{4,}
      | (?<![A-Za-z0-9])(?:sk|rk)-[A-Za-z0-9_-]{16,}
      | (?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}
      | (?<![A-Za-z0-9])cph_[0-9a-f]{32}
      | (?<![A-Za-z0-9])AKIA[0-9A-Z]{16}
      | (?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}
      | (?<![A-Za-z0-9])(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token)
        \s*[:=]\s*["']?[^\s"'&,;]{4,}
      | (?<![A-Za-z0-9])SALT_AT_REST_KEY(?:_PREVIOUS)?\s*[:=]\s*["']?[^\s"'&,;]{4,}
    )
    """
)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_FORWARDED = re.compile(
    r"(x-forwarded-for\s*[:=]\s*)([^\s,]+(?:\s*,\s*[^\s]+)*)",
    re.IGNORECASE,
)

def redact(text: str) -> str:
    """Hide client addresses and context-anchored secrets in free log text.

    Bare hex is intentionally not matched: ?id=<hex> and utm_content=<hex>
    must reach analytics parsing unchanged.  Call this only on free text that
    is about to be logged; normalized business fields are not redacted.
    """
    text = SECRET_RE.sub(SECRET_REPLACEMENT, text)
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

_TARGETS = (
    "",
    "app",
    "app.api.collect",
    "app.services.visitor",
    "uvicorn",
    "uvicorn.access",
    "uvicorn.error",
)

def install_log_redaction() -> None:
    """Attach the filter once per target logger; safe to call repeatedly."""
    for name in _TARGETS:
        logger = logging.getLogger(name)
        if not any(isinstance(item, RedactClientAddresses) for item in logger.filters):
            logger.addFilter(RedactClientAddresses())

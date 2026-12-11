#!/usr/bin/env python3
"""Evidence run for access-log redaction; exits non-zero if a value leaks."""
from __future__ import annotations

import io
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.logging_redaction import install_log_redaction  # noqa: E402

RAW_ADDRESSES = ("203.0.113.10", "198.51.100.7", "10.0.0.9")
RAW_SECRETS = (
    "Bearer abcdefghijklmnop0123456789",
    "cph_0123456789abcdef0123456789abcdef",
    "password" + "=" + "hunter2hunter2",
)


def main() -> int:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
    access = logging.getLogger("uvicorn.access")
    access.handlers = [handler]
    access.setLevel(logging.INFO)
    access.propagate = False
    install_log_redaction()
    access.info(
        "client=%s x-forwarded-for: %s",
        RAW_ADDRESSES[0],
        f"{RAW_ADDRESSES[1]}, {RAW_ADDRESSES[2]}",
    )
    access.warning("trace client=%s", RAW_ADDRESSES[1])
    access.info("auth=%s callback=%s %s", *RAW_SECRETS)
    output = stream.getvalue().strip()
    print(output)
    leaked = [value for value in RAW_ADDRESSES if value in output]
    leaked += [value for value in RAW_SECRETS if value in output]
    if leaked:
        print(f"LOG REDACTION FAILED ({len(leaked)} raw values)")
        return 1
    print("LOG REDACTION OK (3 lines, 0 raw addresses, 0 raw secrets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

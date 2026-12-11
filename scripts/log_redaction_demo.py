#!/usr/bin/env python3
"""Evidence run for access-log redaction; exits non-zero if an address leaks."""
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
    output = stream.getvalue().strip()
    print(output)
    leaked = [value for value in RAW_ADDRESSES if value in output]
    if leaked:
        print(f"LOG REDACTION FAILED ({len(leaked)} raw addresses)")
        return 1
    print("LOG REDACTION OK (2 lines, 0 raw addresses)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

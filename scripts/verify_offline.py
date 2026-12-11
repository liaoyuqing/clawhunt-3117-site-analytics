#!/usr/bin/env python3
"""One self-contained entry point for the offline acceptance checks.

Runs scripts/offline_checks.py and scripts/offline_e2e.py with the same
interpreter, in a clean environment: no PostgreSQL, no Redis, no network.
Both children use only in-memory SQLite and mocks, so a reviewer can verify
AC2 (schema/privacy) and the 180-day retention rule without any external
service:

    python scripts/verify_offline.py

The PostgreSQL 16 tests remain an additional authoritative check and are
executed only when TEST_DATABASE_URL is supplied; without it they skip.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("offline_checks.py", "offline_e2e.py")
STRIPPED = {
    "TEST_DATABASE_URL",
    "DATABASE_URL",
    "REDIS_URL",
    "SALT_AT_REST_KEY",
    "SALT_AT_REST_KEY_PREVIOUS",
}
COUNT = re.compile(r"OFFLINE (?:CHECKS|E2E) OK \((\d+) checks\)")


def main() -> int:
    env = {key: value for key, value in os.environ.items() if key not in STRIPPED}
    env["PYTHONIOENCODING"] = "utf-8"
    outputs: list[str] = []
    counts: list[int] = []
    for name in SCRIPTS:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / name)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        outputs.append(result.stdout)
        if result.returncode != 0:
            sys.stdout.write(result.stdout)
            sys.stderr.write(result.stderr)
            print(f"OFFLINE VERIFY FAILED ({name} exit {result.returncode})")
            return 1
        matches = COUNT.findall(result.stdout)
        if len(matches) != 1:
            sys.stdout.write(result.stdout)
            print(f"OFFLINE VERIFY FAILED ({name} printed no count)")
            return 1
        counts.append(int(matches[0]))
    for output in outputs:
        sys.stdout.write(output)
    print(f"OFFLINE VERIFY OK (checks={counts[0]}, e2e={counts[1]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

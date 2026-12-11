#!/usr/bin/env python3
"""One self-contained entry point for the offline acceptance checks.

Runs scripts/offline_checks.py and scripts/offline_e2e.py with the same
interpreter.  Both children use only in-memory SQLite and mocks, so a reviewer
can verify AC2 (schema/privacy), AC4 (summary/funnel consistency) and the
180-day retention rule without any external service.

    SALT_AT_REST_KEY=<32-byte key> python scripts/verify_offline.py

The salt wrapping key is required, so the command fails early and actionably
when it is absent.  When TEST_DATABASE_URL is set the command runs in
``MODE=postgres`` and also executes the real pytest suite against that
PostgreSQL 16 database; without it the command runs in ``MODE=sqlite``.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("offline_checks.py", "offline_e2e.py")
COUNT = re.compile(r"OFFLINE (?:CHECKS|E2E) OK \((\d+) checks\)")
PASSED = re.compile(r"(\d+) passed")


def run(
    command: list[str], env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def fail(outputs: list[str], message: str) -> int:
    for output in outputs:
        sys.stdout.write(output)
    print(f"OFFLINE VERIFY FAILED ({message})")
    return 1


def main() -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from app.config import ConfigError, require_salt_at_rest_key

    try:
        require_salt_at_rest_key()
    except ConfigError as exc:
        print(f"OFFLINE VERIFY FAILED (SALT_AT_REST_KEY: {exc})")
        return 2

    mode = "postgres" if os.environ.get("TEST_DATABASE_URL") else "sqlite"
    print(f"OFFLINE VERIFY MODE={mode}")
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    # The offline children do not connect to either service; keep the
    # PostgreSQL URL only for the pytest tier below, never as a key source.
    env.pop("DATABASE_URL", None)
    env.pop("REDIS_URL", None)

    outputs: list[str] = []
    counts: list[int] = []
    for name in SCRIPTS:
        result = run([sys.executable, str(ROOT / "scripts" / name)], env)
        outputs.append(result.stdout)
        if result.returncode != 0:
            outputs.append(result.stderr)
            return fail(outputs, f"{name} exit {result.returncode}")
        matches = COUNT.findall(result.stdout)
        if len(matches) != 1:
            return fail(outputs, f"{name} printed no count")
        counts.append(int(matches[0]))

    pytest_passed = ""
    if mode == "postgres":
        result = run([sys.executable, "-m", "pytest", "-q"], env)
        outputs.append(result.stdout)
        outputs.append(result.stderr)
        if result.returncode != 0:
            return fail(outputs, f"pytest exit {result.returncode} under PostgreSQL 16")
        combined = result.stdout + result.stderr
        if " failed" in combined or " error" in combined:
            return fail(outputs, "pytest reported a failure under PostgreSQL 16")
        matches = PASSED.findall(combined)
        if not matches:
            return fail(outputs, "pytest printed no passed count")
        pytest_passed = f", pytest={matches[-1]} passed"

    for output in outputs:
        sys.stdout.write(output)
    print(f"OFFLINE VERIFY OK (mode={mode}, checks={counts[0]}, e2e={counts[1]}{pytest_passed})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

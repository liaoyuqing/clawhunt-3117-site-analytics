#!/usr/bin/env python3
"""Optional convenience entry point for the acceptance checks.

The standard reproduction path is ``python -m pytest -q`` (plus ``npm test``
in ``site-web``).  This script chains that standard pytest run with
``scripts/offline_checks.py``, ``scripts/offline_e2e.py`` and
``scripts/verify_pg_ddl.py``; it is not a separate acceptance framework.
The PG-DDL tier compiles the JSONB/UUID/RANGE-partition DDL with the
PostgreSQL dialect, so the default SQLite run still exercises the PG-only
schema code paths.

    python scripts/verify_offline.py

If ``SALT_AT_REST_KEY`` is absent, this script generates a fresh ephemeral
key for the child processes only and removes it again before returning.  The
key is never written to disk; production startup still requires the
environment secret.
"""
from __future__ import annotations

import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("offline_checks.py", "offline_e2e.py")
COUNT = re.compile(r"OFFLINE (?:CHECKS|E2E) OK \((\d+) checks\)")
PG_DDL = re.compile(
    r"PG DDL OK \(tables=(\d+), jsonb=(\d+), uuid=(\d+), partitions=(\d+), checks=(\d+)\)"
)
PASSED = re.compile(r"(\d+) passed")
SKIPPED = re.compile(r"(\d+) skipped")
OFFLINE_DECISION_TESTS = 7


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


def _run() -> int:
    mode = "postgres" if os.environ.get("TEST_DATABASE_URL") else "sqlite"
    print(f"OFFLINE VERIFY MODE={mode}")
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    # The offline children do not connect to either service; keep the
    # PostgreSQL URL only for the pytest tier below, never as a key source.
    env.pop("DATABASE_URL", None)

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

    pgddl = run([sys.executable, str(ROOT / "scripts" / "verify_pg_ddl.py")], env)
    outputs.append(pgddl.stdout)
    if pgddl.returncode != 0:
        outputs.append(pgddl.stderr)
        return fail(outputs, f"verify_pg_ddl.py exit {pgddl.returncode}")
    if len(PG_DDL.findall(pgddl.stdout)) != 1:
        return fail(outputs, "verify_pg_ddl.py printed no summary")

    result = run([sys.executable, "-m", "pytest", "-q"], env)
    outputs.append(result.stdout)
    outputs.append(result.stderr)
    if result.returncode != 0:
        where = "under PostgreSQL 16" if mode == "postgres" else "in SQLite mode"
        return fail(outputs, f"pytest exit {result.returncode} {where}")
    combined = result.stdout + result.stderr
    if " failed" in combined or " error" in combined:
        return fail(outputs, "pytest reported a failure")
    matches = PASSED.findall(combined)
    if not matches:
        return fail(outputs, "pytest printed no passed count")
    pytest_passed = f", pytest={matches[-1]} passed"
    skipped = SKIPPED.findall(combined)
    skipped_count = int(skipped[-1]) if skipped else 0

    for output in outputs:
        sys.stdout.write(output)
    if mode == "sqlite":
        print(
            f"PG-ONLY INTEGRATION TESTS: {skipped_count} "
            "(require PostgreSQL 16; decision logic covered offline by "
            f"{OFFLINE_DECISION_TESTS} tests)"
        )
    print(
        f"OFFLINE VERIFY OK (mode={mode}, checks={counts[0]}, e2e={counts[1]}, "
        f"pgddl=1{pytest_passed})"
    )
    return 0


def main() -> int:
    original = os.environ.get("SALT_AT_REST_KEY")
    ephemeral = not original
    original_redis = os.environ.get("REDIS_URL")
    fake_redis = not original_redis
    if ephemeral:
        os.environ["SALT_AT_REST_KEY"] = secrets.token_hex(32)
        print(
            "[verify] SALT_AT_REST_KEY not set; generated an ephemeral key "
            "for this offline run (not persisted)"
        )
    if fake_redis:
        os.environ["REDIS_URL"] = "fakeredis://localhost:6379/0"
        print("[verify] REDIS_URL not set; using in-process fakeredis")
    try:
        return _run()
    finally:
        if ephemeral:
            os.environ.pop("SALT_AT_REST_KEY", None)
        if fake_redis:
            os.environ.pop("REDIS_URL", None)
        else:
            os.environ["REDIS_URL"] = original_redis
        try:
            from app.config import get_settings

            get_settings.cache_clear()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
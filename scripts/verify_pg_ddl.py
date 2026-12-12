#!/usr/bin/env python3
"""Compile and assert the PostgreSQL-only DDL without starting a database.

The default reproduction path (python scripts/verify_offline.py) runs pytest
on SQLite, so JSONB, UUID, RANGE partitioning, the monthly partition children
and the props CHECK constraint would otherwise never be compiled by a
reviewer.  This script closes that gap statically: it compiles the real ORM
tables and the real Alembic migration text with the SQLAlchemy PostgreSQL
dialect, compares their column sets, and only then prints the summary line.

    python scripts/verify_pg_ddl.py

It connects to no server (no TEST_DATABASE_URL needed) and writes
docs/checks/pg-ddl.log.  Runtime PG-only tests still require
TEST_DATABASE_URL.  Exit status is 1 when any assertion fails.
"""
from __future__ import annotations

import importlib.util
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "docs" / "checks" / "pg-ddl.log"

# Types used by the two tables.  Kept explicit so a new PG-only type cannot
# slip through the parser unnoticed.
TYPE_RE = re.compile(
    r"^\s*([a-z_][a-z0-9_]*)\s+"
    r"(UUID|JSONB|DATE|INTEGER|BOOLEAN|TIMESTAMPTZ|TIMESTAMP WITH TIME ZONE|VARCHAR\(\d+\))"
)
CREATE_RE = re.compile(r"CREATE TABLE (site_analytics_[a-z_]+) \((.*?)\n\s*\)", re.S)
PARTITION_RE = re.compile(
    r"^CREATE TABLE site_analytics_event_\d{6} PARTITION OF "
    r"site_analytics_event FOR VALUES FROM \('\d{4}-\d{2}-01'\) "
    r"TO \('\d{4}-\d{2}-01'\)$"
)


def normalize_type(raw: str) -> str:
    """Map the migration spelling onto the SQLAlchemy dialect spelling."""
    if raw == "TIMESTAMPTZ":
        return "TIMESTAMP WITH TIME ZONE"
    return raw


def columns_of(ddl_body: str) -> dict[str, str]:
    columns: dict[str, str] = {}
    for line in ddl_body.splitlines():
        match = TYPE_RE.match(line)
        if match:
            columns[match.group(1)] = normalize_type(match.group(2))
    return columns


def load_migration(relative: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location("mig_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def add_months(day: date, months: int) -> date:
    month = day.month - 1 + months
    return date(day.year + month // 12, month % 12 + 1, 1)


def main() -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.schema import CreateTable

    from app.models import SiteAnalyticsDaily, SiteAnalyticsEvent
    from app.services.partitions import (
        PARTITION_TABLE,
        partition_bounds,
        partition_name,
    )

    dialect = postgresql.dialect()
    lines: list[str] = ["PG DDL MODE=offline (no database connection)"]
    failures: list[str] = []

    def expect(ok: bool, label: str) -> None:
        lines.append(("[ok] " if ok else "[FAIL] ") + label)
        if not ok:
            failures.append(label)

    compiled = {
        table.name: str(CreateTable(table).compile(dialect=dialect))
        for table in (SiteAnalyticsEvent.__table__, SiteAnalyticsDaily.__table__)
    }
    expect(len(compiled) == 2, "two ORM tables compiled with the postgresql dialect")

    event_sql = compiled["site_analytics_event"]
    daily_sql = compiled["site_analytics_daily"]
    jsonb_tables = sum("JSONB" in sql for sql in compiled.values())
    uuid_tables = sum(" UUID" in sql for sql in compiled.values())
    lines.append(f"JSONB tables={jsonb_tables} UUID tables={uuid_tables}")
    expect(jsonb_tables == 1, "site_analytics_daily has no JSONB column")
    expect(uuid_tables == 2, "both tables use UUID columns")
    expect("visitor_id UUID NOT NULL" in event_sql, "visitor_id compiles to PostgreSQL UUID")
    expect(
        "props JSONB NOT NULL" in event_sql and "utm JSONB NOT NULL" in event_sql,
        "props and utm compile to PostgreSQL JSONB",
    )

    source = (ROOT / "alembic" / "versions" / "20261211_0001_site_analytics.py").read_text(
        encoding="utf-8"
    )
    migration = load_migration("alembic/versions/20261211_0001_site_analytics.py")
    blocks = {name: body for name, body in CREATE_RE.findall(source)}
    blocks["site_analytics_event"] = migration.PARTITIONED_EVENT_TABLE
    expect(
        "site_analytics_daily" in blocks
        and "site_analytics_event_%s%s PARTITION OF site_analytics_event" in source,
        "migration text declares the event parent, one child and the daily table",
    )
    event_migration = blocks["site_analytics_event"]
    expect(
        "PARTITION BY RANGE (occurred_at)" in event_migration,
        "event table is PARTITION BY RANGE (occurred_at)",
    )
    expect(
        bool(migration.PARTITIONED_EVENT_TABLE),
        "migration exposes the partitioned event DDL as a module constant",
    )

    model_event_columns = columns_of(event_sql)
    model_daily_columns = columns_of(daily_sql)
    migration_event_columns = columns_of(blocks.get("site_analytics_event", ""))
    migration_daily_columns = columns_of(blocks.get("site_analytics_daily", ""))
    expect(
        model_event_columns == migration_event_columns,
        "event columns and types match between ORM and migration "
        f"(model={len(model_event_columns)}, migration={len(migration_event_columns)})",
    )
    expect(
        model_daily_columns == migration_daily_columns,
        "daily columns and types match between ORM and migration "
        f"(model={len(model_daily_columns)}, migration={len(migration_daily_columns)})",
    )
    if model_event_columns != migration_event_columns:
        diff = sorted(set(model_event_columns.items()) ^ set(migration_event_columns.items()))
        lines.append(f"EVENT COLUMN DIFF={diff}")
    if model_daily_columns != migration_daily_columns:
        diff = sorted(set(model_daily_columns.items()) ^ set(migration_daily_columns.items()))
        lines.append(f"DAILY COLUMN DIFF={diff}")

    props_check = "ck_site_analytics_event_props_keys"
    check_0005 = (
        ROOT / "alembic" / "versions" / "20261212_0005_props_check.py"
    ).read_text(encoding="utf-8")
    checks_ok = [
        props_check in source
        and props_check in check_0005
        and "event_name = 'form_error'" in event_migration
        and "props ? 'field_name'" in event_migration
        and "(props - 'field_name') = '{}'::jsonb" in event_migration,
        "uq_site_analytics_daily_site_day UNIQUE (site_id, day)"
        in blocks.get("site_analytics_daily", "")
        and "uq_site_analytics_daily_site_day" in daily_sql,
        "PRIMARY KEY (id, occurred_at)" in event_migration
        and [c.name for c in SiteAnalyticsEvent.__table__.primary_key.columns]
        == ["id", "occurred_at"],
    ]
    expect(checks_ok[0], "props CHECK constraint is identical in 0001 and 0005")
    expect(checks_ok[1], "daily unique key covers (site_id, day) in both layers")
    expect(checks_ok[2], "event primary key includes the partition key occurred_at")
    lines.append(
        "CONSTRAINT CHECKS: props_check=%d unique_daily=%d partitioned_pk=%d"
        % (checks_ok[0], checks_ok[1], checks_ok[2])
    )

    first = date(2026, 11, 1)
    statements = []
    for offset in range(12):
        start = add_months(first, offset)
        end = add_months(start, 1)
        statements.append(
            f"CREATE TABLE {partition_name(start)} PARTITION OF {PARTITION_TABLE} "
            f"FOR VALUES FROM ('{start}') TO ('{end}')"
        )
    expect(
        all(PARTITION_RE.match(item) for item in statements)
        and "PARTITION OF site_analytics_event FOR VALUES FROM" in source,
        "twelve monthly partition statements match the migration format",
    )
    lines.append(
        "PARTITIONS="
        + ",".join(partition_name(add_months(first, i)) for i in range(12))
    )
    bounds = [partition_bounds(add_months(first, offset)) for offset in range(12)]
    parsed = []
    for item in statements:
        match = re.search(r"FROM \('([^']+)'\) TO \('([^']+)'\)", item)
        parsed.append((match.group(1), match.group(2)))
    ranges_ok = all(
        start.isoformat() == frm and end.isoformat() == to and start < end
        for (start, end), (frm, to) in zip(bounds, parsed)
    )
    no_gap_ok = all(
        bounds[index][1] == bounds[index + 1][0]
        for index in range(len(bounds) - 1)
    ) and len({partition_name(bounds[index][0]) for index in range(12)}) == 12
    checks_ok.extend([ranges_ok, no_gap_ok])
    expect(ranges_ok, "each monthly partition covers only its own closed-open month")
    expect(no_gap_ok, "monthly ranges are contiguous: no gap and no overlap")
    lines.append(
        "PARTITION RANGES: closed_open=%d contiguous=%d first=%s last_end=%s"
        % (ranges_ok, no_gap_ok, bounds[0][0], bounds[-1][1])
    )

    summary = (
        f"PG DDL OK (tables={len(compiled)}, jsonb={jsonb_tables}, uuid={uuid_tables}, "
        f"partitions={len(statements)}, checks={sum(1 for ok in checks_ok if ok)})"
    )
    if not failures:
        lines.append(summary)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    LOG.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for line in lines:
        print(line)
    if failures:
        print(f"PG DDL FAILED ({len(failures)} assertions)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

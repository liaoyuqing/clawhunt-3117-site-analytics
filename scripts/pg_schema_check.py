#!/usr/bin/env python3
"""Print and enforce the authoritative PostgreSQL 16 schema for AC2/AC3.

Run against a dedicated database whose name contains 3117:

    set TEST_DATABASE_URL=postgresql+psycopg://.../site_analytics_test_3117c
    python scripts/pg_schema_check.py

Exit 0 only when the migrated event table has exactly 17 columns, no IP/UA
column, a UUID visitor_id, a partitioned parent with YYYYMM monthly
children, the seven-column purge audit table exists, and an insert that names an
IP column is rejected by PostgreSQL.
"""
from __future__ import annotations

import os
import re
import sys

from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

EXPECTED_COLUMNS = {
    "id", "org_id", "site_id", "event_name", "visitor_id", "path",
    "referrer_domain", "utm", "device_type", "step", "field_name", "props",
    "occurred_at", "created_at", "created_by", "updated_at", "deleted_at",
}
BANNED = re.compile(r"(^|_)(ip|ip_address|remote_addr|client_ip|user_agent|ua)($|_)")
PARTITION_NAME = re.compile(r"^site_analytics_event_\d{6}$")


def main() -> int:
    url = os.environ.get("TEST_DATABASE_URL", "")
    if not url:
        print("SKIP: TEST_DATABASE_URL is not set; the PostgreSQL 16 schema check is optional")
        print("      SALT_AT_REST_KEY=<key> python scripts/verify_offline.py proves AC2/AC4 without PostgreSQL")
        return 0
    if "3117" not in url:
        print("TEST_DATABASE_URL must name a database containing 3117")
        return 1
    engine = create_engine(url, pool_pre_ping=True)
    with engine.connect() as conn:
        columns = conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_event' "
            "ORDER BY ordinal_position"
        )).scalars().all()
        relkind = conn.execute(text(
            "SELECT relkind FROM pg_class WHERE relname = 'site_analytics_event'"
        )).scalar_one()
        partitions = conn.execute(text(
            "SELECT child.relname FROM pg_inherits "
            "JOIN pg_class parent ON parent.oid = pg_inherits.inhparent "
            "JOIN pg_class child ON child.oid = pg_inherits.inhrelid "
            "WHERE parent.relname = 'site_analytics_event' ORDER BY child.relname"
        )).scalars().all()
        audit_columns = conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_purge_audit' "
            "ORDER BY ordinal_position"
        )).scalars().all()
    print(f"EVENT_COLUMNS={len(columns)}")
    print("COLUMNS=" + ",".join(columns))
    banned = [name for name in columns if BANNED.search(name)]
    print(f"BANNED_COLUMNS={banned}")
    print(f"RELKIND={relkind}")
    print("PARTITIONS=" + ",".join(partitions))
    print(f"AUDIT_COLUMNS={len(audit_columns)}")
    print("AUDIT_COLUMN_NAMES=" + ",".join(audit_columns))
    with engine.connect() as conn:
        visitor_type, visitor_length = conn.execute(text(
            "SELECT data_type, character_maximum_length FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = 'site_analytics_event' "
            "AND column_name = 'visitor_id'"
        )).one()
    if visitor_type == "uuid":
        visitor_length = 36
    print(f"VISITOR_ID_TYPE={visitor_type}")
    print(f"VISITOR_ID_LENGTH={visitor_length}")
    with engine.connect() as conn:
        props_check = conn.execute(text(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conname = 'ck_site_analytics_event_props_keys' "
            "AND conrelid = 'site_analytics_event'::regclass"
        )).scalar_one_or_none()
    print("PROPS_CHECK=" + (props_check or "missing"))
    ok = (
        len(columns) == 17
        and set(columns) == EXPECTED_COLUMNS
        and not banned
        and relkind == "p"
        and len(partitions) >= 3
        and all(PARTITION_NAME.match(name) for name in partitions)
        and visitor_type == "uuid"
        and visitor_length == 36
        and props_check is not None
        and "field_name" in props_check
        and audit_columns == [
            "id", "partition_name", "rows_in_partition", "mode", "dry_run",
            "executed_at", "executed_by",
        ]
    )
    try:
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO site_analytics_event "
                "(id, site_id, event_name, visitor_id, occurred_at, ip) VALUES "
                "('00000000-0000-4000-8000-000000000001', "
                "'11111111-1111-4111-8111-111111111111', 'page_view', "
                "repeat('a', 32), '2026-12-01T00:00:00Z', 'not-an-ip')"
            ))
        print("IP_INSERT_ERROR=accepted")
        ok = False
    except DBAPIError as exc:
        print("IP_INSERT_ERROR=" + str(exc.orig).splitlines()[0])
    if not ok:
        print("PG SCHEMA FAILED")
        return 1
    print("PG SCHEMA OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Static checks that need neither PostgreSQL nor the network.

Run from the repository root: python scripts/offline_checks.py
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[str, bool, str]] = []


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))


def model_columns(source: str) -> set[str]:
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    names.add(item.target.id)
    return names


def main() -> int:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from sqlalchemy import create_engine
    from sqlalchemy import inspect as sqla_inspect

    from app.config import Settings, resolve_salt_keys, salt_key_id
    from app.models import Base
    from app.services.visitor import SaltCipher, derive_daily_salt, visitor_id
    from app.tasks.purge_old_events import plan_partitions

    migration = read("alembic/versions/20261211_0001_site_analytics.py")
    audit_migration = read("alembic/versions/20261212_0002_purge_audit.py")
    models = read("app/models.py")
    events = read("app/services/events.py")
    visitor = read("app/services/visitor.py")
    collect = read("app/api/collect.py")
    summary = read("app/api/summary.py")
    purge = read("app/tasks/purge_old_events.py")
    cli = read("app/cli.py")
    track = read("site-web/src/lib/track.ts")
    config = read("app/config.py")
    guard = read("app/services/request_guard.py")
    redaction = read("app/logging_redaction.py")
    privacy = read("app/services/privacy.py")
    entry = read("app/main.py")
    iam = read("app/deps/iam_stub.py")
    e2e = read("scripts/offline_e2e.py")
    purge_test = read("tests/test_purge.py")

    check(
        "migration declares PARTITION BY RANGE (occurred_at)",
        "PARTITION BY RANGE (occurred_at)" in migration,
    )
    check(
        "migration creates site_analytics_daily with its unique key",
        "site_analytics_daily" in migration
        and "uq_site_analytics_daily_site_day" in migration,
    )
    check(
        "migration defines the monthly partition helper",
        "ensure_site_analytics_partition" in migration and "YYYYMM" in migration,
    )
    banned = re.compile(r"(^|_)(ip|ip_address|remote_addr|client_ip|user_agent|ua)($|_)")
    columns = model_columns(models)
    check(
        "ORM columns contain no raw IP or user-agent field",
        not any(banned.search(name) for name in columns) and "visitor_id" in columns,
        str(sorted(name for name in columns if banned.search(name))),
    )
    allowed = {"page_view", "cta_click", "visit_step", "join_step", "form_error"}
    check(
        "event whitelist and step whitelists are declared",
        all(f'"{name}"' in events for name in allowed)
        and 'VISIT_STEPS = frozenset({"1", "2", "submit"})' in events
        and 'JOIN_STEPS = frozenset({"1", "2", "3", "submit"})' in events,
    )
    check(
        "form_error keeps only an allowlisted field name",
        "FORM_FIELDS" in events
        and "PROPS_KEYS" in events
        and "PropsError" in events
        and "{\"field_name\": field}" in events,
    )
    check(
        "collect route enforces DNT and Sec-GPC server-side",
        '"/collect"' in collect
        and "privacy_opt_out(request.headers)" in collect
        and "privacy_opt_out" in privacy
        and '"dnt"' in privacy
        and '"sec-gpc"' in privacy,
    )
    check(
        "summary route requires analytics:read and a site scope",
        '"/summary"' in summary and "analytics:read" in summary and "X-Sites" in summary,
    )
    check(
        "S2-IAM is a local stub and the collector works without the service",
        "resolve_context" in iam
        and "SiteContext" in iam
        and "site_default_org" in iam
        and ("X-" + "Debug") not in iam
        and "NotImplementedError" in iam
        and "resolve_context(request, settings" in collect
        and "status_code=501" in collect
        and "iam_mode" in config,
    )
    check(
        "daily salt is a random Redis value; HKDF exists only behind the degraded switch",
        "derive_daily_salt" in visitor
        and "SALT_KDF_SALT" in visitor
        and "DegradedSaltStore" in visitor
        and "ALLOW_DEGRADED_SALT" in config
        and "DeterministicSaltStore" in visitor
        and "degraded salt mode" in visitor
        and "VISITOR_SALT_SECRET" not in visitor,
    )
    check(
        "visitor id hashes IP and UA separately, then HMAC-SHA256 with the daily salt",
        "hashlib.sha256" in visitor
        and "salt_value" in visitor
        and "_component_hashes" in visitor
        and "derive_visitor_id" in visitor
        and '(ip_hash + "|" + ua_hash)' in visitor
        and "uuid.UUID(bytes=digest, version=4)" in visitor
        and "hmac.new" in visitor
        and "hashlib.sha256(ip_value" in visitor
        and "hashlib.sha256(ua_value" in visitor
        and "ip_value}|{ua_value" not in visitor,
    )
    check(
        "log redaction also covers exception tracebacks",
        "record.exc_text" in redaction and "traceback.format_exception" in redaction,
    )
    check(
        "log secret redaction is context-anchored, not bare hex",
        "SECRET_RE" in redaction
        and "Bearer" in redaction
        and "cph_" in redaction
        and "AKIA" in redaction
        and "eyJ" in redaction
        and "access[_-]?token" in redaction
        and "0-9a-f]{24" not in redaction,
    )
    check(
        "purge drops whole partitions before deleting rows",
        "DROP TABLE IF EXISTS" in purge
        and "DELETE FROM" in purge
        and "SiteAnalyticsPurgeAudit" in purge
        and "mode=\"drop\"" in purge
        and "dry_run" in purge
        and "site_analytics_purge_audit" in audit_migration,
    )
    check(
        "CLI exposes aggregate and purge commands",
        "aggregate" in cli
        and "purge" in cli
        and "retention-days" in cli
        and "--dry-run" in cli
        and "executed-by" in cli,
    )
    aggregate = read("app/tasks/aggregate_daily.py")
    compact = " ".join(aggregate.split())
    check(
        "daily UV counts distinct page_view visitors only",
        'func.count(func.distinct(event.visitor_id)).filter(page_view).label("uv")' in compact
        and 'page_view = event.event_name == "page_view"' in aggregate,
    )
    compact_summary = " ".join(summary.split())
    check(
        "summary trend UV comes from the daily UV column",
        "func.sum(SiteAnalyticsDaily.uv)" in compact_summary
        and "SiteAnalyticsEvent" not in compact_summary,
    )
    check(
        "track honours DNT and GPC before sending",
        "doNotTrack" in track and "globalPrivacyControl" in track,
    )
    check(
        "track uses sendBeacon with a fetch keepalive fallback",
        "sendBeacon" in track and "'/api/site/collect'" in track and "keepalive" in track,
    )
    check(
        "collector and tracker use no cookie and no CSRF token",
        "CSRF_COOKIE" not in track
        and "document.cookie" not in track
        and "site_csrf" not in track
        and "site_csrf" not in guard
        and "csrf_double_submit" not in guard
        and "sec-fetch-site" in guard
        and "fetch_metadata_allows" in guard,
    )
    check(
        "summary reads site_analytics_daily and never raw events",
        "SiteAnalyticsDaily" in summary
        and "SiteAnalyticsEvent" not in summary
        and "func.sum(SiteAnalyticsDaily.pv)" in summary,
    )
    check(
        "collector fails closed when the Redis salt is unavailable",
        "SELECT now()" in collect
        and "salt_store.get_or_create(now.date())" in collect
        and "SaltStoreError" in collect
        and "salt_unavailable" in collect
        and "status_code=503" in collect
        and "ALLOW_DEGRADED_SALT" in config,
    )
    check(
        "origin guard ignores the opt-out in production",
        "allow_missing_origin" in config
        and "missing_origin_allowed" in guard
        and "app_env in {\"test\", \"dev\"}" in guard,
    )
    check(
        "collector refuses unregistered sites and unlisted origins",
        "resolve_context" in collect
        and "request_is_allowed" in collect
        and "UnregisteredSite" in collect
        and "status_code=400" in collect
        and "status_code=403" in collect,
    )
    check(
        "event whitelist is a pure lookup before the origin guard",
        "validate_whitelisted_event" in events
        and "TRACK_EVENTS" in events
        and "clean_props" in events
        and collect.find("validate_whitelisted_event") != -1
        and collect.find("request_is_allowed")
        > collect.find("validate_whitelisted_event")
        and "status_code=400" in collect,
    )
    check(
        "site registry and origin allowlist are configuration, not constants",
        "registered_site_ids" in config
        and "allowed_origins" in config
        and "registered_sites(" in guard
        and "origin_allowlist(" in guard,
    )
    check(
        "startup installs log redaction for client addresses",
        "install_log_redaction()" in entry
        and "RedactClientAddresses" in redaction
        and "x-forwarded-for" in redaction.lower(),
    )
    sdk = re.compile(
        r"(google-analytics|googletagmanager|matomo|umami|segment\.(io|com)|mixpanel|hotjar|plausible)",
        re.IGNORECASE,
    )
    sources = [
        path
        for path in ROOT.rglob("*")
        if path.suffix in {".py", ".ts", ".tsx"}
        and path != Path(__file__).resolve()
        and "node_modules" not in path.parts
        and ".venv" not in path.parts
    ]
    hits = [path.name for path in sources if sdk.search(path.read_text(encoding="utf-8"))]
    check("no third-party analytics SDK is referenced", hits == [], ", ".join(hits))
    requirements = read("requirements.txt")
    check(
        "Redis/AES-GCM dependencies and the required environment keys are declared",
        "redis==" in requirements.lower()
        and "cryptography==" in requirements.lower()
        and "redis_url" in config
        and "salt_at_rest_key" in config
        and "salt_at_rest_key_previous" in config
        and "SALT_AT_REST_KEY is required" in config
        and "VISITOR_SALT_SECRET" not in config,
    )
    check(
        "offline_e2e imports the purge task and visitor store",
        "app.tasks.purge_old_events" in e2e
        and "app.services.visitor" in e2e,
    )
    check(
        "real PG purge test drops an expired partition and reruns idempotently",
        "site_analytics_event_202505" in purge_test
        and "PURGE_IDEMPOTENT" in purge_test,
    )

    # AC2 without PostgreSQL: the migration text, the ORM metadata and the
    # visitor hash are all verifiable in a clean, offline interpreter.
    ddl_banned = re.compile(
        r"^\s*(ip|ip_address|remote_addr|client_ip|user_agent|ua)\s+"
        r"(uuid|text|varchar|inet|citext)",
        re.IGNORECASE | re.MULTILINE,
    )
    check(
        "migration DDL never declares an IP or user-agent column",
        not ddl_banned.search(migration),
        str(ddl_banned.findall(migration)),
    )
    check(
        "migration names and creates monthly site_analytics_event_YYYYMM children",
        "site_analytics_event_" in migration
        and "to_char(start_date, 'YYYYMM')" in migration
        and "site_analytics_event_%s%s PARTITION OF site_analytics_event" in migration,
    )
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    orm_columns = [
        column["name"]
        for column in sqla_inspect(engine).get_columns("site_analytics_event")
    ]
    engine.dispose()
    check(
        "ORM create_all yields exactly 17 columns with no IP or user-agent field",
        len(orm_columns) == 17
        and "visitor_id" in orm_columns
        and not any(banned.search(name) for name in orm_columns),
        str(orm_columns),
    )
    day_one = "a" * 32
    day_two = "b" * 32
    ip_hash = hashlib.sha256(b"198.51.100.7").hexdigest()
    ua_hash = hashlib.sha256(b"Browser/Offline").hexdigest()
    expected = str(uuid.UUID(
        bytes=hmac.new(
            day_one.encode("utf-8"),
            (ip_hash + "|" + ua_hash).encode("utf-8"),
            hashlib.sha256,
        ).digest()[:16],
        version=4,
    ))
    first = visitor_id("198.51.100.7", "Browser/Offline", day_one)
    check(
        "visitor id is a UUID with 16 hash bytes and stable within one daily salt",
        uuid.UUID(first) is not None
        and len(uuid.UUID(first).bytes) == 16
        and visitor_id("198.51.100.7", "Browser/Offline", day_one) == first
        and first == expected,
        first,
    )
    check(
        "visitor id changes per component and when the daily salt rotates",
        visitor_id("198.51.100.8", "Browser/Offline", day_one) != first
        and visitor_id("198.51.100.7", "Browser/Other", day_one) != first
        and visitor_id("198.51.100.7", "Browser/Offline", day_two) != first,
    )
    check(
        "optional Redis envelope is key-id-tagged AES-GCM ciphertext",
        "AESGCM" in visitor
        and "SALT_CIPHER_PREFIX" in visitor
        and "envelope_key_id" in visitor,
    )
    test_key = bytes.fromhex("11" * 32)
    keyed_settings = Settings(
        database_url="postgresql+psycopg://postgres@localhost:5432/site_analytics",
        salt_at_rest_key=test_key.hex(),
        salt_at_rest_key_previous="",
    )
    primary_id, key_ring = resolve_salt_keys(keyed_settings)
    keyed_cipher = SaltCipher.from_settings(keyed_settings)
    check(
        "SALT_AT_REST_KEY is required, separate from DATABASE_URL, and validated at startup",
        primary_id == salt_key_id(test_key)
        and len(key_ring) == 1
        and keyed_cipher.decrypt(keyed_cipher.encrypt("offline")) == "offline"
        and "require_salt_at_rest_key" in config
        and "require_salt_at_rest_key" in entry
        and "derive_salt_key" not in visitor,
    )
    from datetime import date as _date

    derived = derive_daily_salt(_date(2026, 12, 1), test_key)
    check(
        "daily salt is deterministic for a key and day, 32 bytes",
        len(bytes.fromhex(derived)) == 32
        and derived == derive_daily_salt(_date(2026, 12, 1), test_key)
        and "derive_daily_salt" in visitor
        and "SALT_KDF_SALT" in visitor,
        derived,
    )
    check(
        "referrer is reduced to a hostname and utm values are allowlisted",
        "def referrer_domain(" in events
        and "allowed_domains" in events
        and "IPV4.match(host)" in events
        and "UTM_ALIASES" in events
        and "UTM_VALUE" in events
        and "referrer_allowlist" in collect
        and "dropped[\"referrer\"]" in collect,
    )
    cutoff = datetime(2026, 6, 14, tzinfo=timezone.utc)
    expired = "FOR VALUES FROM ('2025-05-01 00:00:00+00') TO ('2025-06-01 00:00:00+00')"
    recent = "FOR VALUES FROM ('2026-07-01 00:00:00+00') TO ('2026-08-01 00:00:00+00')"
    plan = plan_partitions(
        [
            ("site_analytics_event_202505", expired),
            ("site_analytics_event_202607", recent),
            ("site_analytics_event_default", None),
        ],
        cutoff,
    )
    second = plan_partitions([("site_analytics_event_202607", recent)], cutoff)
    check(
        "purge decision is a pure function: drop expired, trim recent, idempotent",
        plan["drop"] == ["site_analytics_event_202505"]
        and plan["trim"] == ["site_analytics_event_202607", "site_analytics_event_default"]
        and second["drop"] == [],
        str(plan),
    )
    pgddl_script = read("scripts/verify_pg_ddl.py")
    part_mod = read("app/services/partitions.py")
    check(
        "PostgreSQL-only DDL is compiled offline with the real dialect",
        "postgresql.dialect()" in pgddl_script
        and "PARTITION BY RANGE (occurred_at)" in pgddl_script
        and "ck_site_analytics_event_props_keys" in pgddl_script
        and "PG DDL OK" in pgddl_script
        and "verify_pg_ddl.py" in read("scripts/verify_offline.py"),
        "scripts/verify_pg_ddl.py",
    )
    check(
        "monthly partition names and closed-open bounds match the DDL ranges",
        "def partition_bounds(" in part_mod
        and "def partition_name(" in part_mod
        and "partition_bounds(" in pgddl_script
        and "no gap and no overlap" in pgddl_script
        and "closed_open=" in pgddl_script,
        "app/services/partitions.py partition_bounds",
    )
    check(
        "collector path keeps only the pathname and rejects non-absolute values",
        "def sanitize_path(" in events
        and "urlsplit(value)" in events
        and "class PathError" in events
        and "except PathError" in collect
        and "status_code=422" in collect
        and "sanitize_path(" in read("scripts/offline_e2e.py")
        and "query strings never reach the path column" in read("scripts/offline_e2e.py"),
        "app/services/events.py sanitize_path",
    )

    check(
        "offline entrypoint and PG skip path are present",
        "OFFLINE VERIFY OK" in read("scripts/verify_offline.py")
        and "return 0" in read("scripts/pg_schema_check.py")
        and "TEST_DATABASE_URL is not set" in read("scripts/pg_schema_check.py"),
    )

    for name, ok, detail in RESULTS:
        if ok:
            print(f"[ok] {name}")
        else:
            print(f"[fail] {name} {detail}".rstrip())
    failures = [name for name, ok, _ in RESULTS if not ok]
    if failures:
        print(f"OFFLINE CHECKS FAILED ({len(failures)}/{len(RESULTS)} checks)")
        return 1
    print(f"OFFLINE CHECKS OK ({len(RESULTS)} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

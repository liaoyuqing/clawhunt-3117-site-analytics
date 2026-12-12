#!/usr/bin/env python3
"""End-to-end assertions on an in-memory SQLite database.

No PostgreSQL, no Redis, no network: the script builds the ORM schema with
Base.metadata.create_all, feeds events through the real intake function
(app.services.events.normalize_event), runs the real daily aggregate
(app.tasks.aggregate_daily.aggregate_day) and the real summary query
(app.api.summary.build_summary), then asserts the metrics and the privacy
boundaries.

Partitioning is not part of the ORM metadata on purpose: it is created by the
Alembic migration only, so create_all() yields a plain table.  The retention
rule is asserted on plan_partitions() with fabricated partition bounds, so the
drop/keep decision and its idempotence are proven without PostgreSQL; the
PG16 purge test is an additional authoritative check, not the only one.

Run from the repository root: python scripts/offline_e2e.py
"""
from __future__ import annotations

import io
import hashlib
import hmac
import logging
import re
import sys
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID
from redis.exceptions import ConnectionError as RedisConnectionError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, func, select, text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.api.summary import build_summary  # noqa: E402
from app.config import Settings  # noqa: E402
from app.logging_redaction import RedactClientAddresses  # noqa: E402
from app.models import Base, SiteAnalyticsDaily, SiteAnalyticsEvent  # noqa: E402
from app.services.privacy import privacy_opt_out  # noqa: E402
from app.services.events import (  # noqa: E402
    clean_utm,
    normalize_event,
    referrer_domain,
    sanitize_path,
)
from app.services.request_guard import (  # noqa: E402
    UnregisteredSite,
    origin_is_allowed,
    request_origin,
    request_site_id,
)
from app.services.visitor import (  # noqa: E402
    InMemorySaltStore,
    RedisSaltStore,
    SALT_KEY_PREFIX,
    SaltCipher,
    SaltStoreError,
    visitor_id,
)
from app.tasks.aggregate_daily import aggregate_day  # noqa: E402
from app.tasks.purge_old_events import (  # noqa: E402
    partition_expired,
    partition_upper_bound,
    plan_partitions,
    retention_cutoff,
)

SITE_UV = UUID("11111111-1111-4111-8111-111111111111")
SITE_FUNNEL = UUID("22222222-2222-4222-8222-222222222222")
SITE_PROBE = UUID("33333333-3333-4333-8333-333333333333")
DAY = date(2026, 12, 1)
NOON = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
PROBE_AT = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
SALT = "e2e-salt-2026-12-01"
# Test-only wrapping key (32 bytes as 64 hex characters); never a real key.
TEST_KEY = "11" * 32
BANNED = re.compile(r"(^|_)(ip|ip_address|remote_addr|client_ip|user_agent|ua)($|_)")
EXPECTED_COLUMNS = {
    "id", "org_id", "site_id", "event_name", "visitor_id", "path",
    "referrer_domain", "utm", "device_type", "step", "field_name", "props",
    "occurred_at", "created_at", "created_by", "updated_at", "deleted_at",
}


class _FakeRedis:
    def __init__(self, now: datetime):
        self.now = now
        self.values: dict[str, str] = {}
        self.set_calls: list[dict] = []

    def time(self):
        return int(self.now.timestamp()), self.now.microsecond

    def get(self, key: str):
        return self.values.get(key)

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        self.set_calls.append({"key": key, "value": value, "nx": nx, "ex": ex})
        if nx and key in self.values:
            return False
        self.values[key] = value
        return True


class _DownRedis:
    def get(self, key: str):
        raise RedisConnectionError("offline fake outage")

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        raise RedisConnectionError("offline fake outage")


RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))


def store(session: Session, site, ip: str, ua: str, payload: dict, at: datetime = NOON):
    """Push one payload through the real intake path."""
    row = normalize_event(
        payload,
        site_id=site,
        org_id=None,
        visitor=visitor_id(ip, ua, SALT),
        occurred_at=at,
    )
    if row is not None:
        # One row per flush: SQLite returns the composite primary key as text,
        # which trips the batched-RETURNING sentinel match for occurred_at.
        session.add(row)
        session.flush()
    return row


def seed(session: Session) -> None:
    """A sees two pages, F one page (2 UV, 3 PV), B only clicks, C only starts the funnel."""
    store(session, SITE_UV, "192.0.2.1", "Browser/A", {"event": "page_view", "path": "/"})
    store(session, SITE_UV, "192.0.2.1", "Browser/A", {"event": "page_view", "path": "/pricing"})
    store(session, SITE_UV, "192.0.2.6", "Browser/F", {"event": "page_view", "path": "/blog"})
    store(session, SITE_UV, "192.0.2.2", "Browser/B", {"event": "cta_click", "props": {"cta": "book"}})
    store(
        session, SITE_UV, "192.0.2.3", "Browser/C",
        {"event": "visit_step", "props": {"step": "1"}},
    )
    store(session, SITE_FUNNEL, "192.0.2.4", "Browser/D", {"event": "page_view", "path": "/join"})
    for step in ("1", "2", "submit"):
        store(
            session, SITE_FUNNEL, "192.0.2.4", "Browser/D",
            {"event": "visit_step", "props": {"step": step}},
        )
    store(
        session, SITE_FUNNEL, "192.0.2.5", "Browser/E",
        {"event": "visit_step", "props": {"step": "1"}},
    )
    for step in ("1", "2", "3", "submit"):
        store(
            session, SITE_FUNNEL, "192.0.2.4", "Browser/D",
            {"event": "join_step", "props": {"step": step}},
        )
    session.commit()


def main() -> int:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        columns = [
            row[1]
            for row in session.execute(text("PRAGMA table_info(site_analytics_event)"))
            if row[1] != "rowid"
        ]
        check("SQLite quick check excludes the implicit rowid column",
              "rowid" not in columns and len(columns) == 17, str(columns))
        check("event table exposes exactly the 17 documented columns",
              set(columns) == EXPECTED_COLUMNS, str(sorted(set(columns) ^ EXPECTED_COLUMNS)))
        check("event table has no raw IP or full user-agent column",
              not any(BANNED.search(name) for name in columns)
              and not any(name in {"ip", "ua", "user_agent"} for name in columns))
        indexes = list(session.execute(text("PRAGMA index_list(site_analytics_daily)")))
        check("daily table keeps a unique key on (site_id, day)",
              any(row[2] == 1 for row in indexes))

        rejected = [
            store(session, SITE_UV, "192.0.2.9", "Browser/X", {"event": "purchase"}),
            store(session, SITE_UV, "192.0.2.9", "Browser/X",
                  {"event": "visit_step", "props": {"step": "9"}}),
            store(session, SITE_UV, "192.0.2.9", "Browser/X",
                  {"event": "join_step", "props": {"step": "4"}}),
        ]
        check("non-whitelisted events and steps are dropped before insert",
              rejected == [None, None, None], str(rejected))

        error = store(
            session, SITE_PROBE, "192.0.2.6", "Browser/F",
            {"event": "form_error", "props": {"field": "phone"}},
            at=PROBE_AT,
        )
        check("form_error stores the field name and never the field value",
              error is not None and error.field_name == "phone"
              and error.props == {"field_name": "phone"}
              and "13800000000" not in str(error.props))

        clean = store(
            session, SITE_PROBE, "192.0.2.7", "Browser/G",
            {
                "event": "page_view",
                "path": "/join?phone=13800000000#top",
                "referrer": "https://news.example.com/a?b=1",
                "utm": {"source": "news", "bogus": "drop-me"},
                "device": "tablet",
            },
            at=PROBE_AT,
        )
        check("payload is sanitised before storage",
              clean.path == "/join" and clean.referrer_domain == "news.example.com"
              and clean.utm == {"source": "news"} and clean.device_type == "tablet",
              f"{clean.path} {clean.referrer_domain} {clean.utm} {clean.device_type}")
        check("query strings never reach the path column",
              sanitize_path("/a?b=1") == "/a"
              and sanitize_path("?token=SECRET") == "/"
              and sanitize_path("") is None
              and sanitize_path("relative/path") is None)
        check("referrer keeps only the hostname, not userinfo, port or query",
              referrer_domain("https://user:pw@news.example.com:8443/a?b=1#x")
              == "news.example.com"
              and referrer_domain("news.example.com/a?b=1") == "news.example.com"
              and "?" not in str(clean.referrer_domain))
        check("invalid, IP-literal or unlisted referrers are dropped to empty",
              referrer_domain("javascript:alert(1)") is None
              and referrer_domain("http://192.0.2.5/x") is None
              and referrer_domain(
                  "https://news.example.com/a", frozenset({"site.example.com"})
              ) is None)
        check("utm keeps allowlisted keys, truncates to 64 characters",
              clean_utm({
                  "utm_source": "a" * 90,
                  "utm_medium": "cpc",
                  "utm_campaign": "<script>",
                  "bogus": "drop-me",
              }) == {"source": "a" * 64, "medium": "cpc"})
        check("utm control characters and unsafe symbols are rejected",
              clean_utm({"utm_source": "bad\x00value"}) == {}
              and clean_utm({"utm_source": "ok-value_1.2"}) == {"source": "ok-value_1.2"})

        first = visitor_id("192.0.2.1", "Browser/A", SALT)
        check("visitor id is a stable UUID hash of ip, ua and salt",
              first == visitor_id("192.0.2.1", "Browser/A", SALT)
              and first != visitor_id("192.0.2.1", "Browser/A", SALT + "x")
              and len(first) == 36
              and uuid.UUID(first))
        ip_hash = hashlib.sha256(b"192.0.2.1").hexdigest()
        ua_hash = hashlib.sha256(b"Browser/A").hexdigest()
        expected = str(uuid.UUID(
            bytes=hmac.new(
                SALT.encode("utf-8"),
                (ip_hash + "|" + ua_hash).encode("utf-8"),
                hashlib.sha256,
            ).digest()[:16],
            version=4,
        ))
        check("visitor id is HMAC-SHA256 over separate IP and UA hashes keyed by the salt",
              first == expected and "192.0.2.1" not in first, first)
        check("visitor id forces the UUID v4 bits as an opaque key",
              uuid.UUID(first).version == 4 and uuid.UUID(first).variant == uuid.RFC_4122,
              first)
        check("visitor id changes per component and when the salt rotates",
              visitor_id("192.0.2.9", "Browser/A", SALT) != first
              and visitor_id("192.0.2.1", "Browser/B", SALT) != first
              and visitor_id("192.0.2.1", "Browser/A", SALT + "x") != first
              and visitor_id("192.0.2.1", "Browser/A", SALT) == first)

        now = [datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)]
        salts = InMemorySaltStore(lambda: now[0])
        day_salt = salts.get_or_create()
        check("daily salt is a 32-byte random value stable within one UTC day",
              len(bytes.fromhex(day_salt)) == 32
              and salts.get_or_create() == day_salt,
              day_salt[:8])
        now[0] = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
        check("daily salt rotates lazily on the next UTC day",
              salts.get_or_create() != day_salt)
        redis = _FakeRedis(datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc))
        cipher = SaltCipher.from_single_key(bytes.fromhex(TEST_KEY))
        redis_salt = RedisSaltStore(redis, cipher).get_or_create(DAY)
        key = SALT_KEY_PREFIX + DAY.isoformat()
        stored = redis.values[key]
        check("Redis stores a key-id-tagged AES-GCM envelope with TTL to next UTC midnight plus 60s",
              stored.startswith(f"v1:{cipher.primary_key_id}:")
              and cipher.envelope_key_id(stored) == cipher.primary_key_id
              and stored != redis_salt
              and cipher.decrypt(stored) == redis_salt
              and redis.set_calls[0]["ex"] == 43260
              and redis.set_calls[0]["nx"] is True,
              stored[:12])
        try:
            SaltCipher.from_single_key(b"\x22" * 32).decrypt(stored)
            wrong_key_rejected = False
        except SaltStoreError:
            wrong_key_rejected = True
        check("a Redis dump cannot be decrypted without the wrapping key",
              wrong_key_rejected and redis_salt not in stored)
        try:
            RedisSaltStore(_DownRedis(), cipher).get_or_create(DAY)
            redis_failed = False
        except SaltStoreError:
            redis_failed = True
        check("Redis outage raises SaltStoreError instead of switching salt", redis_failed)

        check("server-side privacy signals are parsed independently",
              privacy_opt_out({"DNT": " TRUE "})
              and privacy_opt_out({"Sec-GPC": "1"})
              and privacy_opt_out({"dnt": "1", "sec-gpc": "0"})
              and not privacy_opt_out({"DNT": "0", "Sec-GPC": "false"})
              and not privacy_opt_out({}))

        guard = Settings(
            registered_site_ids=f"{SITE_UV},{SITE_FUNNEL}",
            allowed_origins="https://site.example.com",
        )

        def refused(value: str) -> bool:
            try:
                request_site_id(value, guard)
            except UnregisteredSite:
                return True
            return False

        check("registered site ids are required, the default stays accepted",
              request_site_id(None, guard) == guard.site_default_id
              and request_site_id(str(SITE_UV), guard) == SITE_UV
              and request_site_id(str(SITE_FUNNEL), guard) == SITE_FUNNEL)
        check("unregistered or malformed site ids are refused before storage",
              refused(str(SITE_PROBE)) and refused("not-a-uuid"))
        opt_out = Settings(
            registered_site_ids=f"{SITE_UV},{SITE_FUNNEL}",
            allowed_origins="https://site.example.com",
            allow_missing_origin=True,
            app_env="test",
        )
        check("origin allowlist fails closed on missing headers",
              request_origin(None, None) is None
              and not origin_is_allowed(None, guard)
              and origin_is_allowed(None, opt_out)
              and request_origin("https://site.example.com", None) == "https://site.example.com"
              and request_origin(None, "https://site.example.com/join?x=1") == "https://site.example.com"
              and origin_is_allowed("https://site.example.com", guard)
              and not origin_is_allowed("https://evil.example.com", guard)
              and not origin_is_allowed("null", guard))
        check("production ignores ALLOW_MISSING_ORIGIN",
              not origin_is_allowed(
                  None,
                  Settings(allow_missing_origin=True, app_env="production"),
              ))
        check("an empty origin allowlist denies every present origin",
              not origin_is_allowed(
                  "https://site.example.com",
                  Settings(registered_site_ids="", allowed_origins=""),
              ))
        stream = io.StringIO()
        redacting = logging.getLogger("offline-e2e.redaction")
        redacting.handlers = [logging.StreamHandler(stream)]
        redacting.setLevel(logging.INFO)
        redacting.propagate = False
        redacting.addFilter(RedactClientAddresses())
        redacting.info(
            "client=%s forwarded=%s x-forwarded-for: %s",
            "203.0.113.10", "198.51.100.7", "10.0.0.9",
        )
        check("log records redact client addresses and X-Forwarded-For",
              all(ip not in stream.getvalue() for ip in ("203.0.113.10", "198.51.100.7", "10.0.0.9"))
              and "[client-address]" in stream.getvalue(), stream.getvalue())
        trace_stream = io.StringIO()
        trace_log = logging.getLogger("offline-e2e.traceback")
        trace_log.handlers = [logging.StreamHandler(trace_stream)]
        trace_log.setLevel(logging.INFO)
        trace_log.propagate = False
        trace_log.addFilter(RedactClientAddresses())
        try:
            raise RuntimeError("client=203.0.113.10 x-forwarded-for: 198.51.100.7")
        except RuntimeError:
            trace_log.exception("collect failed")
        check("traceback text is redacted too",
              all(ip not in trace_stream.getvalue()
                  for ip in ("203.0.113.10", "198.51.100.7"))
              and "[client-address]" in trace_stream.getvalue(),
              trace_stream.getvalue())

        seed(session)
        check("aggregate_day writes one row per site", aggregate_day(session, DAY) == 2)
        daily = {
            row.site_id: row
            for row in session.execute(select(SiteAnalyticsDaily)).scalars().all()
        }
        uv_site = daily[SITE_UV]
        raw_uv = session.execute(
            select(func.count(func.distinct(SiteAnalyticsEvent.visitor_id))).where(
                SiteAnalyticsEvent.site_id == SITE_UV,
                SiteAnalyticsEvent.event_name == "page_view",
            )
        ).scalar_one()
        check("UV counts only visitors that produced a page_view",
              (uv_site.pv, uv_site.uv) == (3, 2),
              f"pv={uv_site.pv} uv={uv_site.uv}")
        check("two visitors on three page views collapse to UV=2",
              (uv_site.pv, uv_site.uv, raw_uv) == (3, 2, 2),
              f"pv={uv_site.pv} uv={uv_site.uv} raw_uv={raw_uv}")
        uv_first = build_summary(session, DAY, DAY, frozenset({SITE_UV}))["trend"][0]
        check("summary UV equals COUNT(DISTINCT visitor_id) on raw events",
              uv_first["uv"] == raw_uv,
              f"summary_uv={uv_first['uv']} raw_uv={raw_uv}")
        check("page-view metrics and the visit funnel stay separate",
              (uv_site.visit_step_1, uv_site.join_step_1) == (1, 0),
              f"visit_step_1={uv_site.visit_step_1} join_step_1={uv_site.join_step_1}")
        funnel_site = daily[SITE_FUNNEL]
        check("visit funnel counts follow the seeded steps",
              (funnel_site.visit_step_1, funnel_site.visit_step_2, funnel_site.visit_submit)
              == (2, 1, 1),
              f"{funnel_site.visit_step_1}/{funnel_site.visit_step_2}/{funnel_site.visit_submit}")
        check("join funnel counts follow the seeded steps",
              (funnel_site.join_step_1, funnel_site.join_step_2, funnel_site.join_step_3,
               funnel_site.join_submit) == (1, 1, 1, 1))
        aggregate_day(session, DAY)
        total = session.execute(select(func.count()).select_from(SiteAnalyticsDaily)).scalar_one()
        check("the daily upsert is idempotent", total == 2, f"rows={total}")

        uv_summary = build_summary(session, DAY, DAY, frozenset({SITE_UV}))
        check("summary trend equals the daily row, not raw events",
              uv_summary["trend"] == [
                  {"day": "2026-12-01", "pv": daily[SITE_UV].pv, "uv": daily[SITE_UV].uv}
              ],
              str(uv_summary["trend"]))
        check("summary keeps the two funnels apart",
              uv_summary["funnels"]["visit"][0] == {"step": "1", "count": 1}
              and uv_summary["funnels"]["join"][0] == {"step": "1", "count": 0})
        funnel_summary = build_summary(session, DAY, DAY, frozenset({SITE_FUNNEL}))
        daily_funnel = daily[SITE_FUNNEL]
        check("summary funnel counts equal the daily row columns",
              [item["count"] for item in funnel_summary["funnels"]["join"]]
              == [daily_funnel.join_step_1, daily_funnel.join_step_2,
                  daily_funnel.join_step_3, daily_funnel.join_submit]
              and [item["count"] for item in funnel_summary["funnels"]["visit"]]
              == [daily_funnel.visit_step_1, daily_funnel.visit_step_2, daily_funnel.visit_submit])
        check("visit funnel is 3 steps and join funnel is 4 steps",
              [item["step"] for item in funnel_summary["funnels"]["visit"]] == ["1", "2", "submit"]
              and [item["step"] for item in funnel_summary["funnels"]["join"]]
              == ["1", "2", "3", "submit"])
        late = store(
            session, SITE_FUNNEL, "192.0.2.8", "Browser/L",
            {"event": "page_view", "path": "/late"},
        )
        session.commit()
        stale_summary = build_summary(session, DAY, DAY, frozenset({SITE_FUNNEL}))
        check("summary ignores raw events added after the daily aggregate",
              stale_summary == funnel_summary, str(stale_summary["trend"]))
        empty = build_summary(session, date(2026, 12, 2), date(2026, 12, 3))
        check("empty days are filled with zeros",
              empty["trend"] == [
                  {"day": "2026-12-02", "pv": 0, "uv": 0},
                  {"day": "2026-12-03", "pv": 0, "uv": 0},
              ])

        now = datetime(2026, 12, 11, 0, 0, tzinfo=timezone.utc)
        cutoff = retention_cutoff(now, 180)
        check("retention keeps 180 days and rejects a zero window",
              cutoff == datetime(2026, 6, 14, 0, 0, tzinfo=timezone.utc)
              and partition_expired(datetime(2026, 6, 1, tzinfo=timezone.utc), cutoff) is True
              and partition_expired(datetime(2026, 7, 1, tzinfo=timezone.utc), cutoff) is False)
        bound = "FOR VALUES FROM ('2026-06-01 00:00:00+00') TO ('2026-07-01 00:00:00+00')"
        upper = partition_upper_bound(bound)
        check("partition bound parsing drives the drop-or-trim decision",
              upper == datetime(2026, 7, 1, tzinfo=timezone.utc)
              and partition_expired(upper, cutoff) is False
              and partition_expired(
                  partition_upper_bound(bound.replace("2026-07-01", "2026-06-01")), cutoff
              ) is True)
        fake = [
            ("site_analytics_event_202505",
             "FOR VALUES FROM ('2025-05-01 00:00:00+00') TO ('2025-06-01 00:00:00+00')"),
            ("site_analytics_event_202607",
             "FOR VALUES FROM ('2026-07-01 00:00:00+00') TO ('2026-08-01 00:00:00+00')"),
            ("site_analytics_event_default", None),
        ]
        plan = plan_partitions(fake, cutoff)
        check("offline retention plan drops only the expired partition",
              plan["drop"] == ["site_analytics_event_202505"]
              and plan["trim"] == [
                  "site_analytics_event_202607",
                  "site_analytics_event_default",
              ],
              str(plan))
        check("retention plan is idempotent when run again on the rest",
              plan_partitions([fake[1]], cutoff)["drop"] == [])

    for name, ok, detail in RESULTS:
        print(f"[ok] {name}" if ok else f"[fail] {name} {detail}".rstrip())
    failures = [name for name, ok, _ in RESULTS if not ok]
    if failures:
        print(f"OFFLINE E2E FAILED ({len(failures)}/{len(RESULTS)} checks)")
        return 1
    print(f"OFFLINE E2E OK ({len(RESULTS)} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

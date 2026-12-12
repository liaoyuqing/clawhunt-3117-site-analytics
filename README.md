# Self-hosted site analytics (S4-SITE-044)

Lightweight, first-party analytics for the public site: page views, CTA clicks,
visit and join form funnels, and form validation errors.  The service runs on the
customer cloud account, stores data in PostgreSQL 16, and never loads a
third-party analytics SDK.  Browsers with DNT or GPC enabled are not measured,
no cookie is written, and raw IP addresses and full user-agent strings are never
persisted.

Stack: Python 3.11+, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, Redis,
React + TypeScript + TDesign for `site-web`.  Tests: pytest and Vitest.

## Repository layout

| Path | Contents |
| --- | --- |
| `app/api/collect.py` | `POST /api/site/collect` event intake |
| `app/api/summary.py` | admin summary endpoint and local IAM stub |
| `app/api/aggregate.py` | admin catch-up endpoint for a missed daily aggregate |
| `app/scheduler.py` | APScheduler daily aggregate job at 00:05 UTC |
| `app/deps/iam_stub.py` | S2-IAM adapter seam: local stub by default, explicit 501 in remote mode |
| `app/services/events.py` | whitelist, sanitisation, truncation |
| `app/services/visitor.py` | SHA-256 visitor hash and Redis-backed daily salt |
| `app/services/privacy.py` | server-side DNT/GPC parser |
| `app/services/request_guard.py` | site registry and origin allowlist for the collector |
| `app/logging_redaction.py` | access-log IP and X-Forwarded-For redaction |
| `app/services/partitions.py` | monthly partition helper |
| `app/tasks/aggregate_daily.py` | daily PV/UV and funnel aggregate |
| `app/tasks/purge_old_events.py` | 180-day retention |
| `app/cli.py` | `aggregate` and `purge` commands |
| `alembic/versions/20261211_0001_site_analytics.py` | schema, partitioning, function |
| `alembic/versions/20261212_0002_purge_audit.py` | purge audit table, independent of the 180-day window |
| `alembic/versions/20261212_0003_visitor_id_64.py` | intermediate widen to 64-hex SHA-256 (superseded by 0004) |
| `alembic/versions/20261212_0004_visitor_uuid.py` | final `visitor_id UUID` (namespaced UUIDv5 over the SHA-256 component hashes) |
| `site-web/src/lib/track.ts` | browser `track(event, props)` |
| `site-web/tests/track.test.ts` | DNT/msDoNotTrack/GPC, whitelist, payload tests |
| `tests/` | pytest suite; PostgreSQL 16 tests skip when `TEST_DATABASE_URL` is absent |
| `scripts/verify_offline.py` | optional convenience command that chains pytest and both offline checks |
| `scripts/offline_checks.py` | static checks without a database (45 checks) |
| `scripts/offline_e2e.py` | end-to-end checks on in-memory SQLite, no database (47 checks) |
| `scripts/gen_salt_key.py` | generates the required `SALT_AT_REST_KEY` (32 bytes, base64) |
| `scripts/pg_schema_check.py` | PostgreSQL 16 schema probe; prints SKIP and exits 0 when `TEST_DATABASE_URL` is absent |
| `scripts/log_redaction_demo.py` | deterministic evidence run for access-log redaction |
| `scripts/selftest.sh` / `scripts/selftest.ps1` | compose up, migrate, pytest, migrate down |
| `docker-compose.yml` | disposable PostgreSQL 16 for the self test |
| `docs/checks/` | captured test output used by the delivery report |
| `docs/salt-at-rest.md` | required key and rotation contract for the Redis salt envelope |
| `docs/sql-dialects.md` | why AC4 is not only SQLite: the three core statements compile and run on both dialects |
| `docs/purge-audit.md` | audit ordering, dry-run, failure and three-year retention |

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   POSIX: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# generate the required wrapping key and append it to .env:
python scripts/gen_salt_key.py --dotenv >> .env
# edit DATABASE_URL / REDIS_URL in .env for this deployment
# the app reads the process environment, not the file by itself:
# POSIX: set -a; . ./.env; set +a    Windows: set the variables in the service
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

`SALT_AT_REST_KEY` is **required**.  It is the 32-byte AES-256-GCM key that
wraps each daily salt before Redis stores it (64 hex characters or urlsafe
base64).  It is not a salt and never substitutes for one, and it is
deliberately separate from `DATABASE_URL`, so a database credential leak does
not expose the Redis salt envelope.  Generate it once with
`python scripts/gen_salt_key.py --dotenv`; missing or malformed keys abort
startup with an actionable message.  The rotation contract is in
`docs/salt-at-rest.md`: set the new key and put the old one in
`SALT_AT_REST_KEY_PREVIOUS`; reads re-wrap old envelopes with the new key.  If
both configured keys fail, the day salt is regenerated, only its ciphertext is
written, and that request fails closed (503) with no rows and no plaintext.

These are **two different values**.  `SALT_AT_REST_KEY` only protects the static
Redis envelope; the daily salt inside `visitor_id` is the independently generated
32-byte random value.  The salt is never derived from the wrapping key and the
two values are never equal (pinned by `test_envelope_key_is_not_the_daily_salt`).

```bash
cd site-web
npm install
npm test
```

Run the full suite against a dedicated PostgreSQL 16 database (the fixture
resets the `public` schema, so never point it at a shared database):

```bash
set TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost:5432/site_analytics_test_3117
alembic upgrade head
pytest
```

Without `TEST_DATABASE_URL` the same `pytest` command exits 0 and skips only
the PostgreSQL tests; the offline tests still run.  The test fixture refuses
to reset a database whose name does not contain `3117`.  The captured PG16 run
is `docs/checks/pytest-pg16.log`; it starts with the real `SELECT version()`
line.  The same commands are listed in `docs/sql-dialects.md`.

## Standard tests and optional convenience command

The standard path is the project's own test runners, exactly as for any
FastAPI/PostgreSQL project.  `pytest` is installed by `requirements.txt`:

```bash
python -m pytest -q          # 135 passed, 65 skipped without PostgreSQL
cd site-web && npm test      # 11 passed
```

The 62 skips are PostgreSQL-only cases; each skip reason is visible in the
output.  With a dedicated PostgreSQL 16 database the same command reports
`159 passed` (`docs/checks/pytest-pg16.log`).

The scripts below are optional, not a separate acceptance framework:

| Command | Needs | What it proves |
| --- | --- | --- |
| `python scripts/verify_offline.py` | Python only | convenience wrapper: runs `pytest -q` (SQLite mode, no PostgreSQL-only cases), then `offline_checks.py`, `offline_e2e.py` and `verify_pg_ddl.py`; generates an ephemeral key when none is configured; prints `OFFLINE VERIFY OK (mode=sqlite, checks=45, e2e=47, pgddl=1, pytest=135 passed)` |
| `python scripts/offline_checks.py` | Python only | 45 static invariants: migration SQL and monthly names, 17-column ORM set, whitelist order, privacy branches, PV/UV source, visitor hash, envelope encryption, separate random salt, referrer/utm rules, context-anchored secret redaction, audit-first retention plan |
| `python scripts/offline_e2e.py` | Python only | 47 end-to-end checks on in-memory SQLite: collector, sanitisation, visitor hash, aggregate, summary funnels, fabricated-partition retention plan, site/origin guards, log redaction |
| `TEST_DATABASE_URL=... python scripts/verify_offline.py` | Python + PostgreSQL 16 | `MODE=postgres`: the same pytest suite plus both offline tiers, prints `OFFLINE VERIFY OK (mode=postgres, ...)` from the same four tiers; the recorded PostgreSQL 16 run is `docs/checks/pytest-pg16.log` (`159 passed`) |
| `python scripts/log_redaction_demo.py` | Python only | three synthetic records: addresses become `[client-address]`, credentials become `[secret]`; exits 0 only when no literal value remains |
| `bash scripts/selftest.sh` (or `pwsh scripts/selftest.ps1`) | Docker + PostgreSQL 16 | `alembic upgrade head`, the whole pytest suite on real PostgreSQL, `alembic downgrade base`, container removed |
| `python scripts/pg_schema_check.py` | PostgreSQL 16 (optional) | probes the real schema: 17 columns with no IP/UA column, `relkind='p'` parent, `YYYYMM` partitions, and a rejected `ip` insert; without `TEST_DATABASE_URL` it prints SKIP and exits 0 |

Both offline scripts print a fixed last line (`OFFLINE CHECKS OK (45 checks)`,
`OFFLINE E2E OK (47 checks)`) and exit non-zero on the first failure.
In SQLite mode `verify_offline.py` also prints
`PG-ONLY INTEGRATION TESTS: 50 (require PostgreSQL 16; decision logic covered offline by 7 tests)`;
the seven `tests/test_partitions_offline.py` cases cover quarterly partition
planning and purge drop/trim/keep/idempotence without PostgreSQL.
`verify_offline.py` generates an ephemeral in-process key when
`SALT_AT_REST_KEY` is absent, and when `REDIS_URL` is absent it injects
in-process `fakeredis`; both print one notice and are removed after the run.
Production startup still requires the real key.  It strips `DATABASE_URL` from
the child environment and needs neither PostgreSQL nor a real Redis service.
In `MODE=sqlite` it never runs a PostgreSQL-only
case; in `MODE=postgres` it uses `TEST_DATABASE_URL` for the same pytest suite.
The self test honours an existing `TEST_DATABASE_URL` and skips the container;
the PostgreSQL tests are an extra authoritative layer, not the only proof.
`tests/test_sql_dialects.py` pins that the three core statements are the same
SQL expression for both dialects.

## Configuration and keys

All settings are environment variables (`app/config.py`); no credential is
hard-coded.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | local PostgreSQL URL | SQLAlchemy URL for PostgreSQL 16 |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis URL for the daily salt; read from the environment |
| `SALT_AT_REST_KEY` | **required, no default** | 32-byte AES-256-GCM key (64 hex or base64) that wraps the daily salts before they reach Redis; **only** an envelope key, never the visitor salt; must be separate from `DATABASE_URL`; generate with `python scripts/gen_salt_key.py --dotenv`; missing/malformed aborts startup |
| `SALT_AT_REST_KEY_PREVIOUS` | empty | optional old key, read-only during rotation; old envelopes are re-wrapped with the current key on read |
| `IAM_MODE` | `stub` | `stub` returns fixed `SITE_DEFAULT_ORG`/`SITE_DEFAULT_ID` and never reads client identity headers; `remote` is an explicit 501 until `app/deps/iam_stub.resolve_context` is replaced with token introspection |
| `SITE_DEFAULT_ORG` | `00000000-0000-0000-0000-000000000000` | fixed org returned by the local IAM stub |
| `SITE_DEFAULT_ID` | `00000000-0000-0000-0000-000000000001` | fixed site returned by the local IAM stub; always registered |
| `REGISTERED_SITE_IDS` | empty | comma-separated site ids for deployments that replace the fixed IAM stub; the default stub ignores client site headers |
| `ALLOWED_ORIGINS` | empty | comma-separated `scheme://host[:port]` origins accepted in `Origin`/`Referer`; the hostnames also form the referrer allowlist; empty denies every presented origin and drops every stored referrer |
| `APP_ENV` | `production` | `test`/`dev` enable the local opt-out; any other value hard-ignores it |
| `VISITOR_SALT_EPOCH` | `1` | optional rotation label mixed into the HKDF info; change it to break daily salt continuity on demand |
| `ALLOW_MISSING_ORIGIN` | `false` | local-only opt-out; ignored unless `APP_ENV` is `test`/`dev`, and production startup logs a WARN. There is no switch that disables the origin guard in production |
| `TRUST_PROXY` | `false` | only when true, and the direct peer is in `TRUSTED_PROXIES`, read the first `X-Forwarded-For` hop; otherwise the socket peer is used |
| `TRUSTED_PROXIES` | empty | comma-separated IPv4/IPv6 CIDRs allowed to supply `X-Forwarded-For`; empty trusts none |
| `AGGREGATION_ENABLED` | `true` | register the APScheduler `daily_aggregate` job at 00:05 UTC; set false for tests or operator-managed runs |
| `ANALYTICS_RETENTION_DAYS` | `180` | raw event retention |
| `COLLECT_MAX_BATCH` | `20` | maximum events accepted per request |
| `COLLECT_MAX_BODY_BYTES` | `32768` | larger bodies are acknowledged and dropped |

## Collected fields (inventory)

| Stored field | Source | Notes |
| --- | --- | --- |
| `event_name` | `event` | one of the five whitelisted names |
| `path` | `path` | path only; query string and fragment are removed |
| `referrer_domain` | `referrer` | hostname only (path/query/userinfo/port discarded), lower-cased, at most 255 chars; invalid, IP-literal or unlisted hosts are stored as NULL and counted as dropped |
| `utm` | `utm` | JSONB with only `source`, `medium`, `campaign`, `content`, `term` (also accepts `utm_*` keys); values are `[A-Za-z0-9._-]`, truncated to 64 chars, and control characters/other symbols are dropped |
| `device_type` | `device` | `desktop`, `mobile`, `tablet` or `other` |
| `step` | `props.step` | only for `visit_step` / `join_step`, checked against the step whitelist |
| `field_name` | `props.field` | only for `form_error`; values are discarded |
| `props` | `props` | closed JSONB: only form_error stores `{"field_name": <whitelisted field>}`; every other event stores `{}`; DB CHECK enforces it |
| `visitor_id` | server | standard UUIDv5 string (36 chars): `uuid5(VISITOR_NAMESPACE, "<daily_salt>:<SHA256(ip)>:<SHA256(ua)>")`; component hashes are computed separately; stored as the UUID column type, not a 32/64-hex string; version/variant bits come from uuid5, never overwritten |
| `occurred_at` | server | UTC timestamp, partition key |

Not stored: raw IP address, full user-agent string, cookies, form field values,
query strings, request headers, or any client identifier that survives a day.

## Event whitelist

| Event | Allowed props | Persisted value |
| --- | --- | --- |
| `page_view` | none | `path` |
| `cta_click` | `cta` | accepted for compatibility, not persisted (`props` stays `{}`) |
| `visit_step` | `step` in `1`, `2`, `submit` | `step` column |
| `join_step` | `step` in `1`, `2`, `3`, `submit` | `step` column |
| `form_error` | `field` in the form field allowlist | `field_name` only |

Anything else is rejected with `400` before the origin check and stores no row.
The check is a pure lookup over `TRACK_EVENTS` plus `clean_props` in
`app/services/events.py::validate_whitelisted_event`, so a non-whitelisted event
is refused even from an allowed origin.  The browser check in
`site-web/src/lib/track.ts` is a convenience; the server re-validates every event.

## Privacy controls

- The front end checks `navigator.doNotTrack`, `window.doNotTrack` and
  `navigator.globalPrivacyControl` before building a payload.  When a signal is
  present, `track()` returns `false` and neither `sendBeacon` nor `fetch` is called.
- The server independently drops the whole request when `DNT` or `Sec-GPC` is
  `1` or `true` (case and surrounding spaces ignored), so a modified client or a
  bypassed extension cannot force collection; `app/services/privacy.py` is the
  independent parser and the response carries `X-Analytics-Skipped: privacy`.
- No cookie is read or written anywhere in `site-web`; the beacon body carries no
  cookie and the fallback `fetch` uses `credentials: "omit"`.
- Raw IP and user agent are used only inside `visitor_id()`; each is hashed with
  SHA-256 separately, then the daily salt and the two hex digests form the name of
  a namespaced UUIDv5.  Neither raw value is persisted, and the collector does
  not read `X-Forwarded-For`, so a spoofed proxy header cannot merge or split
  visitors.
- The collector never logs the address, and `install_log_redaction()` (called in
  `create_app()`) rewrites IPv4/IPv6 literals and `X-Forwarded-For` values in
  messages, `%` arguments and exception tracebacks before formatting, so neither
  an access log nor a stack trace can leak the raw address.  Tests:
  `tests/test_log_redaction.py` covers the message and traceback paths.
- The same filter redacts credentials by context, not by bare length: `Bearer`,
  `sk-`/`rk-`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`, `cph_<32 hex>`,
  `AKIA` access-key ids, three-part `eyJ...` JWTs, and
  `password|token|secret|api_key|access_token=<value>` assignments (including URL
  query values).  A bare hex string is deliberately not a secret, so
  `?id=<hex>` and `utm_content=<hex>` survive logging and analytics parsing;
  `tests/test_secret_redaction.py` pins that reverse case.  Redaction is only
  applied to free text on its way to a handler or traceback, never to
  `normalize_event()` fields or guard inputs.
- `X-Site-Id` is checked against `REGISTERED_SITE_IDS` (plus the default site);
  an unregistered or malformed id gets `400` before any row is built.  The origin
  check fails closed: a present `Origin`/`Referer` must be in `ALLOWED_ORIGINS`
  (otherwise `403`), and a request with neither header is also rejected unless
the deployment sets `APP_ENV=test` (or `dev`) and `ALLOW_MISSING_ORIGIN=true` for local development
only; production keeps `false`, and startup logs a WARN when relaxed.
  Tests: `tests/test_request_guard.py` covers both the default and the opt-out.

## Visitor id and daily salt

```text
ip_hash    = SHA256(ip)
ua_hash    = SHA256(user_agent)
visitor_id = uuid5(VISITOR_NAMESPACE, f"{daily_salt}:{ip_hash}:{ua_hash}")  # standard UUIDv5
```

The IP hash and the UA hash are computed separately, matching the stated
"IP hash + UA hash + daily salt" requirement literally; the three parts form the
name hashed by `uuid.uuid5()`.  uuid5 sets the RFC 4122 version (5) and variant
bits itself, so no bit is overwritten after derivation and two inputs that share
a long prefix still produce different ids.
The raw IP and user agent live only inside the function call frame and are
never persisted or logged.

The daily salt is **runtime data, not configuration or a secret**.  It is
generated lazily by the first request of each UTC day as 32 random bytes,
envelope-encrypted, and stored in Redis under
`site:analytics:salt:<YYYY-MM-DD>` for all collector processes.  No background
job or operator action is required; the request path itself creates the current
day's salt and the old key expires naturally:

```text
plaintext salt  = secrets.token_hex(32)          # 64 hex chars = 32 bytes
stored value    = "v1:" + key_id + ":" + base64(nonce || AES-256-GCM(plaintext, key))
key             = SALT_AT_REST_KEY (required, exactly 32 bytes, from the environment)
key_id          = sha256(key)[:8]
TTL             = seconds until the next UTC midnight + 60
```

The AES key above is only the envelope key.  The daily salt is the random value
itself; it is not the AES key and it is not derived from it.

- the ciphertext and TTL are written with Redis `SET ... NX EX`, so the first
  collector creates the value and later collectors decrypt and reuse it; every UTC
  day gets a new random salt and the old key expires one minute after the boundary.
  If an existing key has no expiry or a TTL shorter than the remaining seconds,
  the request path repairs it with `EXPIRE`; this is idempotent;
- **the wrapping key is required and independent of `DATABASE_URL`**:
  `SALT_AT_REST_KEY` must be supplied as a 32-byte secret; it is deliberately not
  derived from the database credential, so a leaked `DATABASE_URL` does not expose
  the Redis envelope and there is no secret reuse through HKDF.  Missing or
  malformed keys abort startup; there is no derived fallback;
- **rotation = new key plus previous key**: set the new `SALT_AT_REST_KEY` and the
  old one as `SALT_AT_REST_KEY_PREVIOUS`; decryption tries the primary key then the
  previous key, and a value opened with the previous key is immediately re-wrapped
  with the new key.  One read pass migrates the day salt, then remove the previous
  key.  If both configured keys fail, the old day salt is unusable: the store
  discards it, generates a fresh random salt, writes only its ciphertext and
  raises `SaltStoreError`; the collector returns 503 before inserting any row.
  No plaintext and no old salt are ever used;
- a Redis dump alone does not reveal the salts and cannot reproduce visitor ids:
  each value is authenticated ciphertext tied to a key outside Redis.  The key
  lives in the deployment secret manager / `.env`, never in this repository and
  never in Redis.  A leaked `SALT_AT_REST_KEY` is still not sufficient for
  long-term deanonymisation: the attacker also needs a Redis dump and must
  decrypt it during the same UTC day.  The salt expires at the next UTC
  midnight (+60s), so cross-day linkage is impossible and only same-day
  candidate-IP probing against a stolen dump is in scope;
- the collector takes the current UTC date and TTL clock from Redis `TIME`, so a
  stale caller-supplied date is ignored and moving the process clock cannot
  extend or replay a salt;
- if Redis is unavailable, `SaltStoreError` makes the collector return `503` with
  `Retry-After: 1` and store no rows.  It never silently derives or reuses another
  salt, which would split or merge daily UV counts;
- if the day key is missing (including after a Redis flush), the store generates
  a fresh random salt, writes only its ciphertext, increments the process-local
  `salt_regenerated_total` counter, logs a WARN line with the UTC date and no IP
  or UA, and continues serving.  Only that day's visitor continuity is lost;
  there is no cross-day linkage because every UTC day already has its own salt.
- a leaked daily salt exposes only same-day linkability for that date; the next UTC
  day is a new random value and the leaked key expires at midnight.

## Storage and partitioning

`site_analytics_event` is `PARTITION BY RANGE (occurred_at)` with one partition
per UTC month, e.g. `site_analytics_event_202612`.  The migration creates the
first partitions and installs `ensure_site_analytics_partition(date)`, which the
collector calls before inserting so a new month is created on demand.  Indexes:
`(site_id, occurred_at)` and `(event_name, occurred_at)`.  AC2 is reviewable
without PostgreSQL: `offline_checks.py` reads the migration text (partition
clause, monthly names, no IP/UA column), builds the ORM metadata on SQLite and
asserts the exact 17-column set, and checks the visitor hash.  When
`TEST_DATABASE_URL` is set, `tests/test_pg_schema.py` additionally asserts the
real parent `relkind`, the partition children and a rejected `ip` insert; that
PG16 run is captured in `docs/checks/pg-schema.log`.

`site_analytics_daily` keeps one row per `(site_id, day)` with `pv`, `uv`, and the
visit/join step counts.  The APScheduler job `daily_aggregate` runs the same
`aggregate_day` function at **00:05 UTC every day**; `AGGREGATION_ENABLED=false`
disables registration for tests or operator-managed deployments.  The admin
catch-up endpoint `POST /api/site-admin/aggregate?day=YYYY-MM-DD` requires the
`admin` role and calls the same idempotent function; `python -m app.cli
aggregate --day YYYY-MM-DD` remains the manual fallback.  AC4 is not only asserted on
SQLite: `tests/test_sql_dialects.py` compiles the aggregate, trend and funnel
statements with both dialects and asserts the same columns, predicates,
aggregates and grouping; the same statements run under PostgreSQL 16 in the
pytest tier (`docs/checks/pytest-pg16.log`).  See `docs/sql-dialects.md`.

| Metric | Counted from | Rule |
| --- | --- | --- |
| `pv` | `page_view` rows | one per page view |
| `uv` | distinct `visitor_id` among `page_view` rows | visitors that produced no page view are not counted |
| `visit_step_*`, `visit_submit` | `visit_step` rows | grouped by `step`, no PV/UV denominator |
| `join_step_*`, `join_submit` | `join_step` rows | grouped by `step`, independent of the visit funnel |

PV and UV share one source, so a day cannot report more unique visitors than
page views.  `app/tasks/aggregate_daily.py::daily_metrics` writes the daily row;
`app/api/summary.py` reads that row only.  The summary never scans raw events,
so the scheduler or the catch-up endpoint must run before querying; a missing
row is reported as zero until the aggregate runs.

Raw events are kept for 180 days.  `python -m app.cli purge --retention-days 180`
drops a monthly partition when its whole range is older than the cutoff, and
falls back to `DELETE` for the partition that straddles the cutoff or for the
default table.  The decision is a pure function,
`app/tasks/purge_old_events.py::plan_partitions(partitions, cutoff)`, which
returns the exact `drop`/`trim` lists; `offline_checks.py` and
`offline_e2e.py` exercise it with fabricated bounds (expired 2025-05, kept
2026-07, default table) and assert the second run drops nothing.  PostgreSQL is
only the executor and an extra authoritative test.

`--dry-run` writes one `site_analytics_purge_audit` row per candidate with
`mode=dry_run`, `rows_in_partition` and the operator, and drops nothing.  A real
run **commits the audit row first**, then drops the partition; a failed drop
changes that row to `mode=failed`.  The audit table is not partitioned, is never
targeted by the 180-day purge, and is retained for three years
(`AUDIT_RETENTION_DAYS=1095`).  The drop is a physical raw-event retention
policy required by AC2/retention, not a soft delete of a business table: the
business tables keep their `deleted_at` columns.

## API

### `POST /api/site/collect`

Body: one object or an array of up to 20 objects.

```json
{"event":"visit_step","props":{"step":"2"},"path":"/visit","referrer":"https://example.com/news","utm":{"source":"news"},"device":"mobile"}
```

Returns `204` for accepted, oversized or privacy-signalled requests; a privacy
drop also carries `X-Analytics-Skipped: privacy`,
`400` for a non-whitelisted event or an unregistered/malformed `X-Site-Id`, and
`403` for an origin outside
`ALLOWED_ORIGINS`.  Optional `X-Site-Id` selects a registered site; otherwise
`SITE_DEFAULT_ID` is used.  DNT/GPC are checked before these guards and always
win with `204`.

### `GET /api/site-admin/analytics/summary?from=&to=`

Requires the local IAM stub headers: `X-User-Id`, `X-Roles` (must contain
`analytics:read` or `admin`) and `X-Sites` (comma-separated UUIDs, or `*`).
Dates are ISO `YYYY-MM-DD`; `from <= to`; the span is at most 366 days.  Invalid
input returns `422`; a missing user `401`; a missing role or site scope `403`.

```json
{
  "trend": [{"day": "2026-12-01", "pv": 42, "uv": 17}],
  "funnels": {
    "visit": [{"step": "1", "count": 12}, {"step": "2", "count": 7}, {"step": "submit", "count": 3}],
    "join": [{"step": "1", "count": 9}, {"step": "2", "count": 6}, {"step": "3", "count": 4}, {"step": "submit", "count": 2}]
  }
}
```

Empty days are included with zeros so a chart has a regular x-axis.  The query
reads `site_analytics_daily` only (trend and both funnels), so it is consistent
with the aggregate by construction.  A day without an aggregate row is zero;
the scheduler, catch-up endpoint or manual CLI must run first.

## Dependencies and S2-IAM integration points

The collector depends on S2-IAM for one mapping: authenticated caller ->
`(org_id, site_id, agent_id)`, plus the `analytics:read` / `admin` role check
used by the admin summary.  No S2-IAM service is required for local review:

- `app/deps/iam_stub.py::resolve_context(request)` is the collector seam.
  `IAM_MODE=stub` (default) returns fixed `SITE_DEFAULT_ORG` and
  `SITE_DEFAULT_ID`, with `agent_id=None`; it **does not parse any client
  identity header** (client debug identity headers and `X-Site-Id` are ignored).  It performs no
  I/O and is only for local/test use; production must use `IAM_MODE=remote`
  with the S2-IAM adapter.
- `app/api/summary.py::get_principal()` is the admin seam: it reads
  `X-User-Id`, `X-Roles` and `X-Sites`, requires `analytics:read` (or `admin`),
  and rejects an empty site scope instead of treating it as global access.
- With `IAM_MODE=remote`, both paths fail closed: `resolve_context` raises
  `NotImplementedError` and the collector returns 501; the summary returns 501
  from `get_principal`.  The caller must handle the 501 as "S2-IAM not wired".
- To integrate the real service, replace `resolve_context` with a token
  introspection call and return the same `SiteContext` fields.  The production
  call needs the S2-IAM introspection URL, the service credential/Authorization
  header (from the secret store, never the repository), and the response fields
  `org_id`, `site_id`, `agent_id` plus the role/scope claims.  No business code
  below the collector needs to change: it already consumes only `SiteContext`.
- Integration test recommendation: set `IAM_MODE=remote`, assert the collector
  returns 501 and writes zero rows, then replace the adapter with a mocked
  introspection response and assert the same fields reach the event row.
  `tests/test_iam_stub.py` covers the default stub, the 501 mode and the zero
  writes; `scripts/offline_checks.py` asserts the no-S2-IAM offline path.

The local debug header contract must never be exposed on a public origin; it is
for local review and integration tests only.

## Tests and evidence

- `npm test` in `site-web` runs Vitest with jsdom and mocks `sendBeacon`; it
  asserts zero calls under navigator/window DNT, `navigator.msDoNotTrack` and GPC,
  zero calls for non-whitelisted events, the exact beacon payload, and that no
  cookie is written (10 tests).
- `python -m pytest -q` is the standard first path.  Without `TEST_DATABASE_URL`
   it exits 0 with `135 passed, 65 skipped`; the 65 skips are the PostgreSQL-only
  cases and each skip reason is visible.  With a dedicated PostgreSQL 16
  database it reports `159 passed` (`docs/checks/pytest-pg16.log`).
- `python scripts/verify_offline.py` is the optional
  convenience entry point.  It chains that same pytest run with
  `offline_checks.py`, `offline_e2e.py` and the offline PG-DDL compile; in SQLite mode it runs no
  PostgreSQL-only case.  It prints
  `OFFLINE VERIFY OK (mode=sqlite, checks=45, e2e=47, pgddl=1, pytest=135 passed)`.  With
  `TEST_DATABASE_URL` it prints `MODE=postgres` and the real pytest count.
- `python scripts/offline_checks.py` (45 checks) does not connect to PostgreSQL
  or the network; it reads the migration and ORM metadata, builds the 17-column
  model on SQLite, checks the visitor hash and envelope-encryption code, the
  referrer/utm rules, the pure partition plan, the TypeScript privacy branches
  and context-anchored secret redaction.
- `python scripts/offline_e2e.py` (47 checks) builds the schema with
  `Base.metadata.create_all` on in-memory SQLite and asserts the whitelist drop,
  the `form_error` field-name-only rule, PV/UV and both funnels, the daily-row
  equality, the encrypted Redis salt with TTL and wrong-key failure, referrer
  host normalisation, utm truncation/rejection, the fabricated-partition
  retention plan and idempotence, the fail-closed origin guard, server-side
  privacy headers, traceback redaction and the seeded secret forms.
- Captured output lives in `docs/checks/`: `verify-offline.log`,
  `verify-offline-pg.log`, `offline-checks.log`,
  `offline-e2e.log`, `pytest-pg16.log`,
  `pytest-offline.log`, `vitest.log`, `log-redaction.log`, `alembic.log`,
  `alembic-down.log`, `selftest.log`, `pg-schema.log`, `purge-pg16.log` and
  `purge-real.log`.
- `tests/test_request_guard.py` covers site registration and Origin/Referer
  allowlisting, including the default-deny empty allowlist;
  `tests/test_log_redaction.py` covers filter installation and the collector
  path end to end; `tests/test_secret_redaction.py` pins the context-anchored
  secret forms and the bare-hex reverse case; `tests/test_events.py` covers
  referrer/utm sanitisation offline; `tests/test_salt_cipher.py` covers the
  required key at startup, current-key encryption, previous-key re-wrapping,
  double-mismatch regeneration plus the 503/zero-write route, and ciphertext in
  override mode, the AES/envelope and visitor-salt separation and the Redis-flush
  regeneration counter; `tests/test_purge_audit.py` pins audit-before-drop, dry-run and the
  failed-drop row; `tests/test_collect_order.py` pins whitelist-before-origin;
  `tests/test_sql_dialects.py` pins the PostgreSQL/SQLite statement equivalence.

## Known boundaries

- Redis is required for event intake; if it is unavailable the collector returns
  `503` without storing rows.  The daily salt itself is runtime data in Redis,
  encrypted at rest with the required `SALT_AT_REST_KEY`, which is intentionally
  separate from `DATABASE_URL` and has no derived fallback.  The deployment must
  supply and rotate that one secret; startup fails fast when it is absent or
  malformed.  Rotation loses at most the current day's visitor continuity by
  design (see `docs/salt-at-rest.md`).  Rate limiting is left to the deployment edge.
- The purge is a physical retention drop with an audit trail, not a soft delete:
  `site_analytics_purge_audit` records the partition, row count, mode, dry-run
  flag, timestamp and operator before the DROP.  The audit table is retained for
  three years and never touched by the 180-day event purge.  `--dry-run` writes
  audit rows only.
- The daily aggregate is scheduled by APScheduler (00:05 UTC) and can be
  retried by the admin endpoint or CLI; purge remains a CLI entry point. The deployment's own
  automation or operator runs them, outside this repository.
- Monthly partitioning exists only in the Alembic migration, so the SQLAlchemy
  models can also be created on SQLite (that is what `offline_e2e.py` does);
  `JSONB` and `uuid` are dialect variants in `app/models.py`.  The offline run is
  not a smoke test only: it asserts the migration's partition clause and monthly
  naming, the 17-column ORM set and the pure retention plan.  PostgreSQL 16
  remains an additional authoritative layer for `relkind`, real child tables and
  a rejected `ip` insert, and its tests skip when `TEST_DATABASE_URL` is absent.
- The collector hashes the direct peer address only and deliberately ignores
  `X-Forwarded-For`; behind a reverse proxy that changes the peer address, the
  deployment must terminate at the proxy and forward the real client address at
  the socket layer (PROXY protocol), not via a browser-supplied header.
- No customer name, real person or production data is present; all example ids
  and hosts are fictitious.

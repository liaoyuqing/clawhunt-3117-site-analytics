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
| `app/services/events.py` | whitelist, sanitisation, truncation |
| `app/services/visitor.py` | HMAC visitor hash and Redis-backed daily salt |
| `app/services/privacy.py` | server-side DNT/GPC parser |
| `app/services/request_guard.py` | site registry and origin allowlist for the collector |
| `app/logging_redaction.py` | access-log IP and X-Forwarded-For redaction |
| `app/services/partitions.py` | monthly partition helper |
| `app/tasks/aggregate_daily.py` | daily PV/UV and funnel aggregate |
| `app/tasks/purge_old_events.py` | 180-day retention |
| `app/cli.py` | `aggregate` and `purge` commands |
| `alembic/versions/20261211_0001_site_analytics.py` | schema, partitioning, function |
| `site-web/src/lib/track.ts` | browser `track(event, props)` |
| `site-web/tests/track.test.ts` | DNT/GPC, whitelist, payload tests |
| `tests/` | pytest suite; PostgreSQL 16 tests skip when `TEST_DATABASE_URL` is absent |
| `scripts/verify_offline.py` | one command that runs both offline checks in a clean environment |
| `scripts/offline_checks.py` | static checks without a database (39 checks) |
| `scripts/offline_e2e.py` | end-to-end checks on in-memory SQLite, no database (43 checks) |
| `scripts/gen_salt_key.py` | generates the optional `SALT_AT_REST_KEY` override (32 bytes, base64) |
| `scripts/pg_schema_check.py` | PostgreSQL 16 schema probe; prints SKIP and exits 0 when `TEST_DATABASE_URL` is absent |
| `scripts/log_redaction_demo.py` | deterministic evidence run for access-log redaction |
| `scripts/selftest.sh` / `scripts/selftest.ps1` | compose up, migrate, pytest, migrate down |
| `docker-compose.yml` | disposable PostgreSQL 16 for the self test |
| `docs/checks/` | captured test output used by the delivery report |
| `docs/salt-at-rest.md` | default derivation and rotation contract for the Redis salt envelope |

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   POSIX: source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# edit DATABASE_URL / REDIS_URL in .env for this deployment
# the app reads the process environment, not the file by itself:
# POSIX: set -a; . ./.env; set +a    Windows: set the variables in the service
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

No new secret is required.  The AES-256-GCM key that wraps the daily salts is
derived with HKDF-SHA256 from the already required `DATABASE_URL` (salt
`site-analytics/salt-at-rest`, info `v1`).  `SALT_AT_REST_KEY` is only an
optional 32-byte override for deployments that keep the Redis key material
separate from the database credential; when absent the application starts and
uses the derived key.  It is not a salt and never substitutes for one.  The
rotation contract is in `docs/salt-at-rest.md`: the default rotates with the
database credential, while an override rotation accepts the old key as
`SALT_AT_REST_KEY_PREVIOUS` and re-wraps old envelopes on read.  An envelope
that cannot be opened is discarded, the day salt is regenerated, and that
request fails closed (503) with no rows and no plaintext.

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
to reset a database whose name does not contain `3117`.

## One-command verification

Three tiers, from no database at all to the full suite:

| Command | Needs | What it proves |
| --- | --- | --- |
| `python scripts/verify_offline.py` | Python only | runs both offline tiers in a clean environment and prints `OFFLINE VERIFY OK (checks=39, e2e=43)`; this is sufficient to review AC2 and the retention rule without PostgreSQL |
| `python scripts/offline_checks.py` | Python only | 39 static invariants: migration SQL and monthly names, 17-column ORM set, whitelist, privacy branches, PV/UV source, visitor hash, envelope encryption, referrer/utm rules, context-anchored secret redaction, pure retention plan |
| `python scripts/offline_e2e.py` | Python only | 43 end-to-end checks on in-memory SQLite: collector, sanitisation, visitor hash, aggregate, summary funnels, fabricated-partition retention plan, site/origin guards, log redaction |
| `python scripts/log_redaction_demo.py` | Python only | three synthetic records: addresses become `[client-address]`, credentials become `[secret]`; exits 0 only when no literal value remains |
| `bash scripts/selftest.sh` (or `pwsh scripts/selftest.ps1`) | Docker + PostgreSQL 16 | `alembic upgrade head`, the whole pytest suite on real PostgreSQL, `alembic downgrade base`, container removed |
| `python scripts/pg_schema_check.py` | PostgreSQL 16 (optional) | probes the real schema: 17 columns with no IP/UA column, `relkind='p'` parent, `YYYYMM` partitions, and a rejected `ip` insert; without `TEST_DATABASE_URL` it prints SKIP and exits 0 |

Both offline scripts print a fixed last line (`OFFLINE CHECKS OK (39 checks)`,
`OFFLINE E2E OK (43 checks)`) and exit non-zero on the first failure.
`verify_offline.py` strips `DATABASE_URL`, `TEST_DATABASE_URL`, `REDIS_URL`,
`SALT_AT_REST_KEY` and `SALT_AT_REST_KEY_PREVIOUS` from the child environment,
which proves the offline path needs no external service and that the default
key derives from the built-in database URL.  The self test honours an existing
`TEST_DATABASE_URL` and skips the container; the PostgreSQL tests are an extra
authoritative layer, not the only proof.

## Configuration

All settings are environment variables (`app/config.py`); no credential is
hard-coded.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | local PostgreSQL URL | SQLAlchemy URL for PostgreSQL 16 |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis URL for the daily salt; read from the environment |
| `SALT_AT_REST_KEY` | empty (derive from `DATABASE_URL`) | optional 32-byte AES-256-GCM override that wraps the daily salts before they reach Redis; generate with `python scripts/gen_salt_key.py --dotenv`, keep outside the repo; never required |
| `SALT_AT_REST_KEY_PREVIOUS` | empty | previous override accepted during rotation; old envelopes are re-wrapped with the current key on read |
| `SITE_DEFAULT_ID` | `00000000-0000-0000-0000-000000000001` | site used when `X-Site-Id` is absent; always registered |
| `REGISTERED_SITE_IDS` | empty | comma-separated site ids the collector accepts via `X-Site-Id` |
| `ALLOWED_ORIGINS` | empty | comma-separated `scheme://host[:port]` origins accepted in `Origin`/`Referer`; the hostnames also form the referrer allowlist; empty denies every presented origin and drops every stored referrer |
| `ALLOW_MISSING_ORIGIN` | `false` | opt-out for privacy extensions: when true, requests with neither `Origin` nor `Referer` are accepted; the deployment explicitly accepts the residual risk |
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
| `props` | `props` | sanitised JSONB; `form_error` is always `{}`, `cta_click` keeps `cta` |
| `visitor_id` | server | 32 hex chars: `HMAC-SHA256(key=daily_salt, msg=ip + "|" + ua)[:32]` |
| `occurred_at` | server | UTC timestamp, partition key |

Not stored: raw IP address, full user-agent string, cookies, form field values,
query strings, request headers, or any client identifier that survives a day.

## Event whitelist

| Event | Allowed props | Persisted value |
| --- | --- | --- |
| `page_view` | none | `path` |
| `cta_click` | `cta` | `props.cta`, at most 64 chars |
| `visit_step` | `step` in `1`, `2`, `submit` | `step` column |
| `join_step` | `step` in `1`, `2`, `3`, `submit` | `step` column |
| `form_error` | `field` in the form field allowlist | `field_name` only |

Anything else is acknowledged with `204` and discarded.  The browser check in
`site-web/src/lib/track.ts` is a convenience; the server re-validates every event
in `app/services/events.py`.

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
- Raw IP and user agent are used only inside `visitor_id()` and are never persisted;
  the collector does not read `X-Forwarded-For`, so a spoofed proxy header cannot
  merge or split visitors.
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
  the deployment sets `ALLOW_MISSING_ORIGIN=true` for privacy extensions.
  Tests: `tests/test_request_guard.py` covers both the default and the opt-out.

## Visitor id and daily salt

`visitor_id = HMAC-SHA256(key=daily_salt, message=ip + "|" + user_agent)[:32]`.
The salt is an HMAC key, not a concatenated suffix, so a leaked hash cannot be
attacked with length extension; the raw IP and user agent live only inside the
function call frame and are never persisted or logged.

The daily salt is **runtime data, not configuration or a secret**.  It is
generated once per UTC day as 32 random bytes, envelope-encrypted, and stored in
Redis under `visitor:salt:<YYYY-MM-DD>` for all collector processes:

```text
plaintext salt  = secrets.token_hex(32)          # 64 hex chars = 32 bytes
stored value    = "v1:" + key_id + ":" + base64(nonce || AES-256-GCM(plaintext, key))
default key     = HKDF-SHA256(DATABASE_URL, salt="site-analytics/salt-at-rest", info="v1")
key_id          = "db:<sha256(key)[:8]>" or "env:<sha256(key)[:8]>"
TTL             = seconds until the next UTC midnight
```

- the ciphertext and TTL are written with Redis `SET ... NX EX`, so the first
  collector creates the value and later collectors decrypt and reuse it; every UTC
  day gets a new random salt and the old key expires at the UTC boundary;
- **no new required secret**: with no override the 32-byte AES-256-GCM key is
  derived from the already required `DATABASE_URL`.  `SALT_AT_REST_KEY` is only an
  optional override (64 hex characters or base64) for deployments that separate
  the Redis key material from the database credential; `SALT_AT_REST_KEY_PREVIOUS`
  is read-only during that override rotation;
- **default rotation = rotate the database credential**: envelopes carry
  `db:<hash>` key ids, so an old envelope cannot be opened by the new key.  The
  store discards it, generates a fresh day salt, writes only its ciphertext and
  raises `SaltStoreError`; the collector returns 503 before inserting any row, so
  no plaintext and no old salt are ever used.  The next request uses the new day
  salt; only same-day visitor continuity is lost;
- **override rotation = new key plus old key**: set the new `SALT_AT_REST_KEY` and
  the old one as `SALT_AT_REST_KEY_PREVIOUS`; decryption tries the primary key then
  the previous key, and a value opened with the previous key is immediately
  re-wrapped with the new key.  One read pass migrates the day salt.  Removing both
  overrides falls back to the derived key, so an old override envelope fails closed;
- a Redis dump alone does not reveal the salts and cannot reproduce visitor ids:
  each value is authenticated ciphertext tied to a key outside Redis; the optional
  override lives in the deployment secret manager / `.env`, never in this
  repository, and the default key is never stored in Redis either;
- the collector takes the UTC date from PostgreSQL `now()` and the TTL clock from
  Redis `TIME`, so moving the process clock cannot extend or replay a salt;
- if Redis is unavailable, `SaltStoreError` makes the collector return `503` with
  `Retry-After: 1` and store no rows.  It never silently derives or reuses another
  salt, which would split or merge daily UV counts;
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
visit/join step counts.  `python -m app.cli aggregate --day YYYY-MM-DD` upserts
it idempotently; schedule it after UTC midnight.

| Metric | Counted from | Rule |
| --- | --- | --- |
| `pv` | `page_view` rows | one per page view |
| `uv` | distinct `visitor_id` among `page_view` rows | visitors that produced no page view are not counted |
| `visit_step_*`, `visit_submit` | `visit_step` rows | grouped by `step`, no PV/UV denominator |
| `join_step_*`, `join_submit` | `join_step` rows | grouped by `step`, independent of the visit funnel |

PV and UV share one source, so a day cannot report more unique visitors than
page views.  `app/tasks/aggregate_daily.py::daily_metrics` writes the daily row;
`app/api/summary.py` reads that row only.  The summary never scans raw events,
so run `python -m app.cli aggregate --day YYYY-MM-DD` before querying; a missing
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

## API

### `POST /api/site/collect`

Body: one object or an array of up to 20 objects.

```json
{"event":"visit_step","props":{"step":"2"},"path":"/visit","referrer":"https://example.com/news","utm":{"source":"news"},"device":"mobile"}
```

Returns `204` for accepted, discarded, oversized or privacy-signalled requests;
a privacy drop also carries `X-Analytics-Skipped: privacy`,
`400` for an unregistered/malformed `X-Site-Id`, and `403` for an origin outside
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
the scheduler must run `python -m app.cli aggregate --day YYYY-MM-DD` first.

## S2-IAM integration point

`app/api/summary.py::get_principal()` is a stub.  Production replaces it with an
S2-IAM token introspection call that returns the user id, roles and the site ids
the user may read; the rest of the handler already filters every query by
`site_id`.  The header contract is local-only and must not be exposed publicly.
The required role is `analytics:read` (or `admin`), and an empty site scope is
rejected rather than treated as global access.

## Tests and evidence

- `pytest` without `TEST_DATABASE_URL` exits 0: the offline tests run and the
  PostgreSQL tests skip (36 passed, 43 skipped on the captured run).  With a
  dedicated PostgreSQL 16 database the full suite runs Alembic on a clean
  schema and reports **79 passed**.
- `npm test` in `site-web` runs Vitest with jsdom and mocks `sendBeacon`; it
  asserts zero calls under DNT and GPC, zero calls for non-whitelisted events,
  the exact beacon payload, and that no cookie is written (9 tests).
- `python scripts/verify_offline.py` is the review entry point for AC2 and the
  retention rule; it strips database/Redis/key variables from the child
  environment and prints `OFFLINE VERIFY OK (checks=39, e2e=43)`.
- `python scripts/offline_checks.py` (39 checks) does not connect to PostgreSQL
  or the network; it reads the migration and ORM metadata, builds the 17-column
  model on SQLite, checks the visitor hash and envelope-encryption code, the
  referrer/utm rules, the pure partition plan, the TypeScript privacy branches
  and context-anchored secret redaction.
- `python scripts/offline_e2e.py` (43 checks) builds the schema with
  `Base.metadata.create_all` on in-memory SQLite and asserts the whitelist drop,
  the `form_error` field-name-only rule, PV/UV and both funnels, the daily-row
  equality, the encrypted Redis salt with TTL and wrong-key failure, referrer
  host normalisation, utm truncation/rejection, the fabricated-partition
  retention plan and idempotence, the fail-closed origin guard, server-side
  privacy headers, traceback redaction and the seeded secret forms.
- Captured output lives in `docs/checks/`: `verify-offline.log`,
  `offline-checks.log`, `offline-e2e.log`, `pytest.log`, `pytest-offline.log`,
  `vitest.log`, `log-redaction.log`, `alembic.log`, `alembic-down.log`,
  `selftest.log`, `pg-schema.log` and `purge-real.log`.
- `tests/test_request_guard.py` covers site registration and Origin/Referer
  allowlisting, including the default-deny empty allowlist;
  `tests/test_log_redaction.py` covers filter installation and the collector
  path end to end; `tests/test_secret_redaction.py` pins the context-anchored
  secret forms and the bare-hex reverse case; `tests/test_events.py` covers
  referrer/utm sanitisation offline and `tests/test_visitor.py` covers envelope
  encryption, the derived default key, key-id failure and both rotation paths.

## Known boundaries

- Redis is required for event intake; if it is unavailable the collector returns
  `503` without storing rows.  The daily salt itself is runtime data in Redis,
  encrypted at rest with a key derived from `DATABASE_URL`; no new secret is
  required, and `SALT_AT_REST_KEY` is an optional override rather than a startup
  dependency.  Rotation loses at most the current day's visitor continuity by
  design (see `docs/salt-at-rest.md`).  Rate limiting is left to the deployment edge.
- The aggregate and purge commands are CLI entry points; the deployment scheduler
  (cron, systemd timer or a job runner) is outside this repository.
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

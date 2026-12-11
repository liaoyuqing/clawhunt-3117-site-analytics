# SQL dialect equivalence for AC4

AC4 (the summary funnel must equal the daily aggregate) is not verified only
on SQLite.  The offline e2e run uses in-memory SQLite for speed, while the
authoritative schema, partitioning and live query execution are exercised on
PostgreSQL 16 by the pytest suite.  To make the relationship explicit, the
application exposes the three core statements as builder functions and
`tests/test_sql_dialects.py` compiles each one with both the PostgreSQL and the
SQLite SQLAlchemy dialect:

| Builder | Used by | Claim |
| --- | --- | --- |
| `app.tasks.aggregate_daily.daily_metrics_statement` | `aggregate_day` | PV, UV and both funnels are one GROUP BY query |
| `app.api.summary.trend_statement` | `build_summary` | the trend reads `site_analytics_daily`, never raw events |
| `app.api.summary.funnel_totals_statement` | `build_summary` | both funnels sum the daily columns, no GROUP BY |

The test normalizes only bind markers and literal values, then asserts the two
compiled strings are identical.  It also asserts the selected column lists,
`WHERE` predicates (including the direct `occurred_at >=` / `<` range that lets
PostgreSQL prune monthly partitions), aggregate functions (`count`,
`count(DISTINCT ...)`, `sum`, `coalesce`) and `GROUP BY`/`ORDER BY` are the same.
Only the dialect changes; there is no second hand-written SQL path.

The same three statements are executed for real by:

- `scripts/offline_e2e.py` on SQLite (43 checks, including the daily-row equals
  summary assertion and the fabricated-partition retention plan);
- `pytest -q` with `TEST_DATABASE_URL` pointing at a dedicated PostgreSQL 16
  database (103 passed on the captured run), including the partition, purge and
  summary tests;
- `python scripts/verify_offline.py` in `MODE=postgres`, which runs both offline
  scripts and the full pytest suite and prints the real passed count.

Reproduce the PostgreSQL 16 tier with either a local service or a container:

```bash
# option A: a PostgreSQL 16 instance you already run
export TEST_DATABASE_URL=postgresql+psycopg://postgres:<password>@127.0.0.1:5432/site_analytics_test_3117
python -m pytest -q

# option B: a disposable container
docker run --rm -d --name pg16-3117 -e POSTGRES_PASSWORD=<password> -p 5432:5432 postgres:16
export TEST_DATABASE_URL=postgresql+psycopg://postgres:<password>@127.0.0.1:5432/site_analytics_test_3117
python -m pytest -q
```

The database name must contain `3117`; the fixture resets the `public` schema.
Captured raw output is in `docs/checks/pytest-pg16.log` with the real server
version line, and the offline SQLite run is in `docs/checks/pytest-offline.log`.

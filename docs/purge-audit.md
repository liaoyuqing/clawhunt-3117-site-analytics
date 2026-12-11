# Retention audit and physical partition drops

AC2/retention requires raw events to be deleted after 180 days.  Deleting a
whole monthly partition is a physical retention action, not a soft delete of a
business table; the business tables keep their `deleted_at` columns.

## Audit table

`site_analytics_purge_audit` (migration `20261212_0002`) is a normal,
non-partitioned table in the same database:

| Column | Meaning |
| --- | --- |
| `id` | audit row UUID |
| `partition_name` | monthly partition being considered or dropped |
| `rows_in_partition` | exact row count before the decision |
| `mode` | `dry_run`, `drop` or `failed` |
| `dry_run` | true only for `--dry-run` rows |
| `executed_at` | database timestamp |
| `executed_by` | operator or scheduler label (`--executed-by`, default `purge_old_events`) |

The audit table is independent of the 180-day event window and is retained for
three years (`AUDIT_RETENTION_DAYS = 3 * 365`).  The event purge never deletes
from it.

## Ordering

1. `--dry-run` computes the candidate partitions and row counts, writes one
   `mode=dry_run` audit row per candidate, and drops nothing.
2. A real run writes and **commits** one `mode=drop` audit row before executing
   `DROP TABLE`.  The drop is therefore auditable even if the process dies after
   the drop.
3. If the drop raises, the committed row is changed to `mode=failed`; the
   transaction is rolled back and the partition is left in place.
4. Trimming a partition that straddles the cutoff uses `DELETE` and is not a
   partition drop; the result reports `deleted_rows`.

Pinned by `tests/test_purge_audit.py` (offline ordering, dry-run, failure) and
`tests/test_purge.py` (real PostgreSQL 16 drop plus audit).  The captured PG16
run is `docs/checks/purge-pg16.log`.
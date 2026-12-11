"""Retention: drop whole monthly partitions past retention, else delete rows.

The cut-off decision is a set of pure functions so it can be asserted without
a PostgreSQL server: retention_cutoff() turns "now minus N days" into an
instant, partition_expired() says whether one partition upper bound is wholly
older than that instant, and plan_partitions() turns a list of (name, bound)
pairs into the exact drop/trim lists the task then executes.  PostgreSQL is
only the executor and an extra authoritative check, never the only place the
retention rule can be verified.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models import SiteAnalyticsPurgeAudit

PARTITION_PREFIX = "site_analytics_event_"
DEFAULT_PARTITION = "site_analytics_event_default"
DEFAULT_RETENTION_DAYS = 180
# The audit trail is retained for three years, independently of the 180-day
# raw-event window.  The purge never deletes from the audit table.
AUDIT_RETENTION_DAYS = 3 * 365
_SAFE_NAME = re.compile(r"^site_analytics_event_[0-9_]+$")
_UPPER_BOUND = re.compile(r"TO \('([^']+)'\)")


def retention_cutoff(now: datetime, retention_days: int = DEFAULT_RETENTION_DAYS) -> datetime:
    """Instant before which raw events are expired."""
    if retention_days < 1:
        raise ValueError("retention_days must be positive")
    return now - timedelta(days=retention_days)


def partition_expired(upper: datetime | None, cutoff: datetime) -> bool:
    """True when the whole partition range ends at or before the cut-off."""
    return upper is not None and upper <= cutoff


def partition_upper_bound(bound: str | None) -> datetime | None:
    """Parse the upper bound out of a pg_get_expr() partition range."""
    match = _UPPER_BOUND.search(bound or "")
    if not match:
        return None
    parsed = datetime.fromisoformat(match.group(1).replace(" ", "T"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def plan_partitions(
    partitions: list[tuple[str, str | datetime | None]], cutoff: datetime
) -> dict[str, list[str]]:
    """Return {"drop": [...], "trim": [...]} without touching a database.

    A whole partition is dropped only when its upper bound is at or before the
    cut-off; the default and any non-monthly table are always trimmed row by
    row, because dropping them would remove data newer than the cut-off.
    Running the plan again against the remaining partitions yields no drop,
    which is what makes the purge idempotent.
    """
    drop: list[str] = []
    trim: list[str] = []
    for name, bound in partitions:
        if name == DEFAULT_PARTITION or not _SAFE_NAME.match(name):
            trim.append(name)
            continue
        upper = bound if isinstance(bound, datetime) else partition_upper_bound(bound)
        if partition_expired(upper, cutoff):
            drop.append(name)
        else:
            trim.append(name)
    return {"drop": drop, "trim": trim}


def list_partitions(session: Session) -> list[tuple[str, str | None]]:
    rows = session.execute(
        text(
            """
            SELECT child.relname, pg_get_expr(child.relpartbound, child.oid)
            FROM pg_inherits
            JOIN pg_class parent ON parent.oid = pg_inherits.inhparent
            JOIN pg_class child ON child.oid = pg_inherits.inhrelid
            WHERE parent.relname = 'site_analytics_event'
            ORDER BY child.relname
            """
        )
    ).all()
    return [(row[0], row[1]) for row in rows]


def partition_row_count(session: Session, name: str) -> int:
    """Count rows before a destructive drop; the name is allowlisted first."""
    if name == DEFAULT_PARTITION or not _SAFE_NAME.match(name):
        raise ValueError(f"refusing to count an unsafe partition name: {name!r}")
    return int(session.execute(text(f'SELECT count(*) FROM "{name}"')).scalar_one())


def drop_partition(session: Session, name: str) -> None:
    """Drop one whole monthly partition after the audit row is committed."""
    if not _SAFE_NAME.match(name):
        raise ValueError(f"refusing to drop an unsafe partition name: {name!r}")
    session.execute(text(f'DROP TABLE IF EXISTS "{name}"'))


def _write_audit(
    session: Session,
    *,
    partition_name: str,
    rows_in_partition: int,
    mode: str,
    dry_run: bool,
    executed_by: str,
) -> SiteAnalyticsPurgeAudit:
    """Commit the audit row before the destructive action it describes."""
    row = SiteAnalyticsPurgeAudit(
        partition_name=partition_name,
        rows_in_partition=rows_in_partition,
        mode=mode,
        dry_run=dry_run,
        executed_by=executed_by,
    )
    session.add(row)
    session.commit()
    return row


def purge_old_events(
    session: Session,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now: datetime | None = None,
    dry_run: bool = False,
    executed_by: str = "purge_old_events",
) -> dict:
    """Drop expired partitions with an audit-first trail; trim the rest.

    ``--dry-run`` writes one audit row per candidate partition with
    mode=dry_run and does not drop or delete anything.  A real run writes and
    commits the audit row first, then drops the table; if the drop fails the
    row is changed to mode=failed.  This is a physical retention policy for
    raw events, not a soft delete of a business table.
    """
    now = now or datetime.now(timezone.utc)
    cutoff = retention_cutoff(now, retention_days)
    plan = plan_partitions(list_partitions(session), cutoff)
    candidates = [name for name in plan["drop"] if _SAFE_NAME.match(name)]
    row_counts = {
        name: partition_row_count(session, name) for name in candidates
    }
    if dry_run:
        for name in candidates:
            _write_audit(
                session,
                partition_name=name,
                rows_in_partition=row_counts[name],
                mode="dry_run",
                dry_run=True,
                executed_by=executed_by,
            )
        return {
            "cutoff": cutoff.isoformat(),
            "dropped": [],
            "would_drop": candidates,
            "failed": [],
            "deleted_rows": 0,
            "audited": len(candidates),
        }
    dropped: list[str] = []
    failed: list[dict] = []
    for name in candidates:
        audit = _write_audit(
            session,
            partition_name=name,
            rows_in_partition=row_counts[name],
            mode="drop",
            dry_run=False,
            executed_by=executed_by,
        )
        try:
            drop_partition(session, name)
            session.commit()
            dropped.append(name)
        except Exception as exc:  # pragma: no cover - failure path is mocked
            session.rollback()
            audit.mode = "failed"
            session.add(audit)
            try:
                session.commit()
            except Exception:  # pragma: no cover - last-resort logging
                session.rollback()
            failed.append({"partition": name, "error": type(exc).__name__})
    deleted = 0
    for name in plan["trim"]:
        if name != DEFAULT_PARTITION and not _SAFE_NAME.match(name):
            continue
        result = session.execute(
            text(f'DELETE FROM "{name}" WHERE occurred_at < :cutoff'),
            {"cutoff": cutoff},
        )
        deleted += max(result.rowcount, 0)
    session.commit()
    return {
        "cutoff": cutoff.isoformat(),
        "dropped": dropped,
        "failed": failed,
        "deleted_rows": deleted,
        "audited": len(candidates),
    }

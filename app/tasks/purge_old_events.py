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

PARTITION_PREFIX = "site_analytics_event_"
DEFAULT_PARTITION = "site_analytics_event_default"
DEFAULT_RETENTION_DAYS = 180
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


def purge_old_events(
    session: Session,
    *,
    retention_days: int = DEFAULT_RETENTION_DAYS,
    now: datetime | None = None,
) -> dict:
    """Drop partitions wholly older than the cutoff; trim the rest."""
    now = now or datetime.now(timezone.utc)
    cutoff = retention_cutoff(now, retention_days)
    plan = plan_partitions(list_partitions(session), cutoff)
    for name in plan["drop"]:
        if not _SAFE_NAME.match(name):
            continue
        session.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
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
    return {"cutoff": cutoff.isoformat(), "dropped": plan["drop"], "deleted_rows": deleted}

"""Retention: drop whole monthly partitions past retention, else delete rows.

The cut-off decision is a pair of pure functions so it can be asserted without
a PostgreSQL server: retention_cutoff() turns "now minus N days" into an
instant, and partition_expired() says whether a partition upper bound is wholly
older than that instant.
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
    dropped: list[str] = []
    deleted = 0
    for name, bound in list_partitions(session):
        if name == DEFAULT_PARTITION or not _SAFE_NAME.match(name):
            result = session.execute(
                text(f'DELETE FROM "{name}" WHERE occurred_at < :cutoff'),
                {"cutoff": cutoff},
            )
            deleted += max(result.rowcount, 0)
            continue
        if partition_expired(partition_upper_bound(bound), cutoff):
            session.execute(text(f'DROP TABLE IF EXISTS "{name}"'))
            dropped.append(name)
        else:
            result = session.execute(
                text(f'DELETE FROM "{name}" WHERE occurred_at < :cutoff'),
                {"cutoff": cutoff},
            )
            deleted += max(result.rowcount, 0)
    session.commit()
    return {"cutoff": cutoff.isoformat(), "dropped": dropped, "deleted_rows": deleted}

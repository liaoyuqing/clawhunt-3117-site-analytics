"""Retention: drop whole monthly partitions past retention, else delete rows."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

PARTITION_PREFIX = "site_analytics_event_"
DEFAULT_PARTITION = "site_analytics_event_default"
_SAFE_NAME = re.compile(r"^site_analytics_event_[0-9_]+$")
_UPPER_BOUND = re.compile(r"TO \('([^']+)'\)")


def _partition_upper_bound(bound: str | None) -> datetime | None:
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
    retention_days: int = 180,
    now: datetime | None = None,
) -> dict:
    """Drop partitions wholly older than the cutoff; trim the rest."""
    if retention_days < 1:
        raise ValueError("retention_days must be positive")
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=retention_days)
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
        upper = _partition_upper_bound(bound)
        if upper is not None and upper <= cutoff:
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

"""Monthly partition naming and pure retention decisions.

The database layer only executes what these pure functions return, so the
same decisions can be checked on SQLite or in a plain unit test without a
PostgreSQL server.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

PARTITION_TABLE = "site_analytics_event"
DEFAULT_PARTITION = f"{PARTITION_TABLE}_default"
_SAFE_NAME = re.compile(r"^site_analytics_event_[0-9_]+$")
_UPPER_BOUND = re.compile(r"TO \('([^']+)'\)")


def partition_name(day: date) -> str:
    return f"{PARTITION_TABLE}_{day:%Y%m}"


def partition_bounds(day: date) -> tuple[date, date]:
    """Return the closed-open [start, end) range a monthly child covers."""
    start = day.replace(day=1)
    return start, _add_months(start, 1)


def _add_months(day: date, months: int) -> date:
    month = day.month - 1 + months
    year = day.year + month // 12
    month = month % 12 + 1
    return date(year, month, 1)


def plan_partitions(
    now: datetime,
    retention_days: int = 180,
    existing: set[str] | None = None,
) -> list[str]:
    """Return the next quarter monthly partitions that still need creating."""
    if retention_days < 1:
        raise ValueError("retention_days must be positive")
    existing = existing or set()
    first = now.date().replace(day=1)
    return [
        partition_name(_add_months(first, offset))
        for offset in range(3)
        if partition_name(_add_months(first, offset)) not in existing
    ]


def _upper_bound(bound: str | None) -> datetime | None:
    match = _UPPER_BOUND.search(bound or "")
    if not match:
        return None
    parsed = datetime.fromisoformat(match.group(1).replace(" ", "T"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def decide_purge_action(
    partitions: list[tuple[str, str | datetime | None]],
    cutoff: datetime,
) -> dict[str, list[str]]:
    """Classify partitions as drop, trim, or keep; no database access."""
    drop: list[str] = []
    trim: list[str] = []
    keep: list[str] = []
    for name, bound in partitions:
        if name == DEFAULT_PARTITION or not _SAFE_NAME.match(name):
            trim.append(name)
            continue
        upper = bound if isinstance(bound, datetime) else _upper_bound(bound)
        if upper is not None and upper <= cutoff:
            drop.append(name)
        else:
            keep.append(name)
    return {"drop": drop, "trim": trim, "keep": keep}


def ensure_partition(session: Session, day: date) -> str:
    """Create the monthly partition through the SQL helper when missing."""
    session.execute(text("SELECT ensure_site_analytics_partition(:day)"), {"day": day})
    return partition_name(day)

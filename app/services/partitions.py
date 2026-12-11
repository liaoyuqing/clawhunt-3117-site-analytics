"""Monthly partition helper for site_analytics_event."""
from __future__ import annotations

from datetime import date

from sqlalchemy import text
from sqlalchemy.orm import Session

PARTITION_TABLE = "site_analytics_event"


def partition_name(day: date) -> str:
    return f"{PARTITION_TABLE}_{day:%Y_%m}"


def ensure_partition(session: Session, day: date) -> str:
    """Create the monthly partition through the SQL helper when missing."""
    session.execute(text("SELECT ensure_site_analytics_partition(:day)"), {"day": day})
    return partition_name(day)

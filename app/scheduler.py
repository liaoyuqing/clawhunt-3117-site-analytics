"""APScheduler entry point for the daily aggregate.

The scheduler is owned by the FastAPI lifespan.  It runs the same
`aggregate_day` function as the CLI, so the job and a manual retry are
idempotent and share one code path.  Set AGGREGATION_ENABLED=false for tests
or for an operator-managed deployment; the admin endpoint remains available
as a catch-up path.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_engine
from app.tasks.aggregate_daily import aggregate_day

DAILY_JOB_ID = "daily_aggregate"
DAILY_CRON_HOUR = 0
DAILY_CRON_MINUTE = 5


def aggregate_for_day(day: date) -> int:
    """Run the real aggregate function in its own database session."""
    with Session(get_engine()) as session:
        return aggregate_day(session, day)


def build_scheduler(settings: Settings | None = None) -> AsyncIOScheduler:
    """Build the scheduler without starting it (tests can inspect the job)."""
    settings = settings or get_settings()
    scheduler = AsyncIOScheduler(timezone="UTC")
    if settings.aggregation_enabled:
        scheduler.add_job(
            lambda: aggregate_for_day(
                (datetime.now(timezone.utc) - timedelta(days=1)).date()
            ),
            CronTrigger(
                hour=DAILY_CRON_HOUR,
                minute=DAILY_CRON_MINUTE,
                timezone="UTC",
            ),
            id=DAILY_JOB_ID,
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
    return scheduler

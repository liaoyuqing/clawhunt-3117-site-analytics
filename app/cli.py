"""Command line entry points for maintenance jobs."""
from __future__ import annotations

import argparse
import json
import os
from datetime import date, datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_engine
from app.tasks.aggregate_daily import aggregate_day
from app.tasks.purge_old_events import purge_old_events


def _yesterday() -> date:
    return (datetime.now(timezone.utc) - timedelta(days=1)).date()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    agg = sub.add_parser("aggregate", help="Aggregate one UTC day into site_analytics_daily")
    agg.add_argument("--day", type=date.fromisoformat, default=_yesterday())
    purge = sub.add_parser("purge", help="Drop or trim events older than the retention window")
    purge.add_argument("--retention-days", type=int, default=get_settings().analytics_retention_days)
    purge.add_argument("--dry-run", action="store_true", help="Write audit rows only; drop nothing")
    purge.add_argument(
        "--executed-by",
        default=os.environ.get("PURGE_EXECUTED_BY", "purge_old_events"),
        help="Operator or job label recorded in the purge audit",
    )
    args = parser.parse_args(argv)
    with Session(get_engine()) as session:
        if args.command == "aggregate":
            total = aggregate_day(session, args.day)
            print(json.dumps({"day": args.day.isoformat(), "sites": total}))
        else:
            print(json.dumps(purge_old_events(
                session,
                retention_days=args.retention_days,
                dry_run=args.dry_run,
                executed_by=args.executed_by,
            )))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

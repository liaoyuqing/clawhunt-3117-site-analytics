"""Admin catch-up endpoint for the daily aggregate."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.summary import Principal, get_principal
from app.db import get_session
from app.tasks.aggregate_daily import aggregate_day

router = APIRouter(prefix="/api/site-admin", tags=["site-admin"])


@router.post("/aggregate")
def aggregate_endpoint(
    day: date | None = Query(default=None),
    session: Session = Depends(get_session),
    principal: Principal = Depends(get_principal),
) -> dict:
    """Catch-up path when the scheduled run was missed; admin only."""
    if "admin" not in principal.roles:
        raise HTTPException(status_code=403, detail="admin role required")
    target = day or (datetime.now(timezone.utc) - timedelta(days=1)).date()
    rows = aggregate_day(session, target)
    return {"day": target.isoformat(), "rows": rows}

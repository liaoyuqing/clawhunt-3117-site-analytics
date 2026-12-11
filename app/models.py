"""ORM models for collected events and daily aggregates.

The PostgreSQL-only column types are declared as dialect variants so the same
metadata can be created on SQLite, which is what the offline end-to-end script
uses.  Partitioning itself stays out of the ORM: it is created by the Alembic
migration, so create_all() on SQLite yields a plain table.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Integer,
    PrimaryKeyConstraint,
    String,
    TypeDecorator,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

UUIDType = Uuid(as_uuid=True)
JSONType = JSON().with_variant(JSONB(), "postgresql")


class VisitorUUID(TypeDecorator):
    """UUID column on PostgreSQL, CHAR(36) on SQLite.

    The collector always binds a ``uuid.UUID``.  Legacy test labels are mapped
    deterministically with uuid5 so the same adapter can also load old fixture
    rows; production values remain RFC 4122 UUID strings.
    """

    impl = String(36)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(Uuid(as_uuid=True))
        return dialect.type_descriptor(String(36))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if not isinstance(value, uuid.UUID):
            try:
                value = uuid.UUID(str(value))
            except ValueError:
                value = uuid.uuid5(uuid.NAMESPACE_DNS, str(value))
        return value if dialect.name == "postgresql" else str(value)

    def process_result_value(self, value, dialect):
        if value is None or isinstance(value, uuid.UUID):
            return value
        return uuid.UUID(str(value))


class Base(DeclarativeBase):
    pass


class SiteAnalyticsEvent(Base):
    """One browser event.  The table is range-partitioned by occurred_at."""

    __tablename__ = "site_analytics_event"
    __table_args__ = (
        PrimaryKeyConstraint("id", "occurred_at", name="pk_site_analytics_event"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    site_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    event_name: Mapped[str] = mapped_column(String(32), nullable=False)
    visitor_id: Mapped[uuid.UUID] = mapped_column(VisitorUUID, nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False, default="/")
    referrer_domain: Mapped[str | None] = mapped_column(String(255))
    utm: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    device_type: Mapped[str] = mapped_column(String(16), nullable=False, default="other")
    step: Mapped[str | None] = mapped_column(String(8))
    field_name: Mapped[str | None] = mapped_column(String(32))
    props: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), onupdate=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SiteAnalyticsDaily(Base):
    """One per-site, per-UTC-day aggregate produced by the daily task."""

    __tablename__ = "site_analytics_daily"
    __table_args__ = (
        UniqueConstraint("site_id", "day", name="uq_site_analytics_daily_site_day"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    site_id: Mapped[uuid.UUID] = mapped_column(UUIDType, nullable=False)
    day: Mapped[date] = mapped_column(Date, nullable=False)
    pv: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uv: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    visit_step_1: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    visit_step_2: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    visit_submit: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    join_step_1: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    join_step_2: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    join_step_3: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    join_submit: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUIDType)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), onupdate=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SiteAnalyticsPurgeAudit(Base):
    """One audit row per retention decision or partition drop.

    This table is deliberately not partitioned and is never targeted by the
    180-day event purge: the audit trail is retained for three years,
    independently from the raw-event retention window.
    """

    __tablename__ = "site_analytics_purge_audit"

    id: Mapped[uuid.UUID] = mapped_column(UUIDType, primary_key=True, default=uuid.uuid4)
    partition_name: Mapped[str] = mapped_column(String(63), nullable=False)
    rows_in_partition: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # mode is dry_run, drop or failed; dry_run is kept separately for reports.
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    executed_by: Mapped[str] = mapped_column(String(128), nullable=False)

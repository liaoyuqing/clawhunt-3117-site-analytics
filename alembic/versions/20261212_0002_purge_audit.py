"""Retention audit table, independent of the 180-day event retention

Revision ID: 20261212_0002
Revises: 20261211_0001
Create Date: 2026-12-12
"""
from __future__ import annotations

from alembic import op

revision = "20261212_0002"
down_revision = "20261211_0001"
branch_labels = None
depends_on = None

AUDIT_TABLE = """
CREATE TABLE site_analytics_purge_audit (
    id UUID NOT NULL,
    partition_name VARCHAR(63) NOT NULL,
    rows_in_partition INTEGER NOT NULL DEFAULT 0,
    mode VARCHAR(16) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT false,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    executed_by VARCHAR(128) NOT NULL,
    CONSTRAINT pk_site_analytics_purge_audit PRIMARY KEY (id)
)
"""


def upgrade() -> None:
    op.execute(AUDIT_TABLE)
    op.execute(
        "CREATE INDEX ix_site_analytics_purge_audit_executed_at "
        "ON site_analytics_purge_audit (executed_at)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS site_analytics_purge_audit")
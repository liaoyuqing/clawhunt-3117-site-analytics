"""Store visitor_id as a UUID (128-bit SHA-256 prefix)

Revision ID: 20261212_0004
Revises: 20261212_0003
Create Date: 2026-12-12
"""
from __future__ import annotations

from alembic import op

revision = "20261212_0004"
down_revision = "20261212_0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE site_analytics_event "
        "ALTER COLUMN visitor_id TYPE UUID "
        "USING left(btrim(visitor_id), 32)::uuid"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE site_analytics_event "
        "ALTER COLUMN visitor_id TYPE CHAR(64) "
        "USING visitor_id::text"
    )

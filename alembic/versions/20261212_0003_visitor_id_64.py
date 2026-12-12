"""Store the full SHA-256 visitor id (64 hex characters)

Revision ID: 20261212_0003
Revises: 20261212_0002
Create Date: 2026-12-12
"""
from __future__ import annotations

from alembic import op

revision = "20261212_0003"
down_revision = "20261212_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE site_analytics_event "
        "ALTER COLUMN visitor_id TYPE CHAR(64) USING visitor_id::text"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE site_analytics_event "
        "ALTER COLUMN visitor_id TYPE CHAR(32) "
        "USING left(visitor_id, 32)"
    )

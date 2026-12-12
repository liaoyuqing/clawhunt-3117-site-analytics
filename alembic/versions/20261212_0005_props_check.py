"""Close the props JSONB schema with a CHECK constraint

Revision ID: 20261212_0005
Revises: 20261212_0004
Create Date: 2026-12-12
"""
from __future__ import annotations

from alembic import op

revision = "20261212_0005"
down_revision = "20261212_0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'ck_site_analytics_event_props_keys'
            ) THEN
                ALTER TABLE site_analytics_event
                ADD CONSTRAINT ck_site_analytics_event_props_keys CHECK (
                    props = '{}'::jsonb
                    OR (event_name = 'form_error' AND props ? 'field_name'
                        AND (props - 'field_name') = '{}'::jsonb)
                );
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE site_analytics_event "
        "DROP CONSTRAINT IF EXISTS ck_site_analytics_event_props_keys"
    )

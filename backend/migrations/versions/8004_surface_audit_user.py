"""surface_audit_events: audit rows from a signed-in user (api_key_id nullable, user_id)

Revision ID: 8004
Revises: 8003
Create Date: 2026-12-22 05:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "8004"
down_revision: str | None = "8003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = "0010"


def upgrade() -> None:
    op.alter_column("surface_audit_events", "api_key_id", nullable=True)
    op.add_column(
        "surface_audit_events",
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
    )


def downgrade() -> None:
    op.drop_column("surface_audit_events", "user_id")
    op.execute("DELETE FROM surface_audit_events WHERE api_key_id IS NULL")
    op.alter_column("surface_audit_events", "api_key_id", nullable=False)

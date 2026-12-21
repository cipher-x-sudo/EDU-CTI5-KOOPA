"""identity_audit_events: audit rows from a signed-in user (api_key_id nullable, user_id)

Revision ID: 6002
Revises: 6001
Create Date: 2026-12-22 05:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "6002"
down_revision: str | None = "6001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = "0010"


def upgrade() -> None:
    op.alter_column("identity_audit_events", "api_key_id", nullable=True)
    op.add_column(
        "identity_audit_events",
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
    )


def downgrade() -> None:
    op.drop_column("identity_audit_events", "user_id")
    op.execute("DELETE FROM identity_audit_events WHERE api_key_id IS NULL")
    op.alter_column("identity_audit_events", "api_key_id", nullable=False)

"""alert deliveries: dedupe key, next_attempt_at, drop coarse unique

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-16 06:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "alert_deliveries"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("dedupe", sa.Text(), nullable=True))
    op.add_column(
        TABLE,
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )
    # Backfill existing rows so the new unique index can be NOT NULL.
    op.execute(
        f"""
        UPDATE {TABLE}
        SET dedupe = COALESCE(finding_id::text, 'none') || ':' || kind || ':' || id::text
        WHERE dedupe IS NULL
        """
    )
    op.alter_column(TABLE, "dedupe", nullable=False)
    op.drop_constraint("uq_alert_deliveries_idempotent", TABLE, type_="unique")
    op.create_unique_constraint(
        "uq_alert_deliveries_dedupe",
        TABLE,
        ["tenant_id", "channel_id", "dedupe"],
    )
    op.create_index("ix_alert_deliveries_next_attempt_at", TABLE, ["next_attempt_at"])
    op.create_index(
        "ix_alert_deliveries_queued_retry",
        TABLE,
        ["status", "next_attempt_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_alert_deliveries_queued_retry", table_name=TABLE)
    op.drop_index("ix_alert_deliveries_next_attempt_at", table_name=TABLE)
    op.drop_constraint("uq_alert_deliveries_dedupe", TABLE, type_="unique")
    op.create_unique_constraint(
        "uq_alert_deliveries_idempotent",
        TABLE,
        ["tenant_id", "finding_id", "channel_id", "kind"],
    )
    op.drop_column(TABLE, "next_attempt_at")
    op.drop_column(TABLE, "dedupe")

"""takedown liveness scheduling columns; alert kind takedown_follow_up

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-16 17:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUESTS = "takedown_requests"


def upgrade() -> None:
    op.add_column(REQUESTS, sa.Column("next_check_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(REQUESTS, sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(REQUESTS, sa.Column("last_check_status", sa.String(length=16), nullable=True))
    op.add_column(REQUESTS, sa.Column("first_down_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(REQUESTS, sa.Column("recheck_until", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_takedown_requests_next_check_at", REQUESTS, ["next_check_at"])

    # Widen kind / change_kinds so takedown_follow_up (18 chars) fits.
    op.execute(
        "ALTER TABLE alert_deliveries ALTER COLUMN kind TYPE varchar(32) USING kind::varchar(32)"
    )
    op.execute(
        "ALTER TABLE alert_rules ALTER COLUMN change_kinds TYPE varchar(32)[] "
        "USING change_kinds::varchar(32)[]"
    )

    op.drop_constraint("ck_alert_deliveries_kind", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "ck_alert_deliveries_kind",
        "alert_deliveries",
        "kind IN ('created', 'escalated', 'reopened', 'test', 'rate_limit', "
        "'takedown_overdue', 'takedown_follow_up')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_alert_deliveries_kind", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "ck_alert_deliveries_kind",
        "alert_deliveries",
        "kind IN ('created', 'escalated', 'reopened', 'test', 'rate_limit', 'takedown_overdue')",
    )
    op.drop_index("ix_takedown_requests_next_check_at", table_name=REQUESTS)
    op.drop_column(REQUESTS, "recheck_until")
    op.drop_column(REQUESTS, "first_down_at")
    op.drop_column(REQUESTS, "last_check_status")
    op.drop_column(REQUESTS, "last_check_at")
    op.drop_column(REQUESTS, "next_check_at")

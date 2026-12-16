"""allow skipped status on collector runs/schedules

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-16 05:20:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint("ck_collector_runs_status", "collector_runs", type_="check")
    op.create_check_constraint(
        "ck_collector_runs_status",
        "collector_runs",
        "status IN ('ok', 'error', 'running', 'timeout', 'skipped')",
    )
    op.drop_constraint("ck_collector_schedules_last_status", "collector_schedules", type_="check")
    op.create_check_constraint(
        "ck_collector_schedules_last_status",
        "collector_schedules",
        "last_status IS NULL OR last_status IN ('ok', 'error', 'running', 'skipped')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_collector_runs_status", "collector_runs", type_="check")
    op.create_check_constraint(
        "ck_collector_runs_status",
        "collector_runs",
        "status IN ('ok', 'error', 'running', 'timeout')",
    )
    op.drop_constraint("ck_collector_schedules_last_status", "collector_schedules", type_="check")
    op.create_check_constraint(
        "ck_collector_schedules_last_status",
        "collector_schedules",
        "last_status IS NULL OR last_status IN ('ok', 'error', 'running')",
    )

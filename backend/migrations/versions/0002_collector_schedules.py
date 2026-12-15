"""collector schedules and run history (core)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-16 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEDULES = "collector_schedules"
RUNS = "collector_runs"


def upgrade() -> None:
    op.create_table(
        SCHEDULES,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("collector_name", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("cron", sa.String(length=64), nullable=True),
        sa.Column("config", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("run_requested", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=16), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_event_count", sa.Integer(), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "last_status IS NULL OR last_status IN ('ok', 'error', 'running')",
            name="ck_collector_schedules_last_status",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "collector_name"),
    )
    op.create_index("ix_collector_schedules_tenant_id", SCHEDULES, ["tenant_id"])
    op.create_index(
        "ix_collector_schedules_due",
        SCHEDULES,
        ["next_run_at"],
    )

    op.create_table(
        RUNS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("collector_name", sa.String(length=64), nullable=False),
        sa.Column("trigger", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "status IN ('ok', 'error', 'running', 'timeout')",
            name="ck_collector_runs_status",
        ),
        sa.CheckConstraint(
            "trigger IN ('scheduled', 'manual')",
            name="ck_collector_runs_trigger",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_collector_runs_tenant_id", RUNS, ["tenant_id"])
    op.create_index("ix_collector_runs_collector_name", RUNS, ["collector_name"])
    op.create_index(
        "ix_collector_runs_tenant_collector_started",
        RUNS,
        ["tenant_id", "collector_name", "started_at"],
    )

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (SCHEDULES, RUNS):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
        )
        op.execute(
            f"""
            DO $$ BEGIN
              IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{app_role}') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {app_role};
              END IF;
            END $$;
            """
        )


def downgrade() -> None:
    op.drop_table(RUNS)
    op.drop_table(SCHEDULES)

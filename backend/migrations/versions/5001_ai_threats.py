"""ai_threats module: ai_watch_items, ai_scans

Revision ID: 5001
Revises: 0001
Create Date: 2026-12-14 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "5001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("ai_threats",)
depends_on: str | Sequence[str] | None = None

WATCH = "ai_watch_items"
SCANS = "ai_scans"


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        WATCH,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("ecosystem", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=300), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("last_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_verdict", sa.String(length=16), nullable=True),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "ecosystem IN ('pypi', 'npm', 'huggingface')", name="ck_ai_watch_items_ecosystem"
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "ecosystem", "name", name="uq_ai_watch_items_name"),
    )
    op.create_index("ix_ai_watch_items_tenant_id", WATCH, ["tenant_id"])

    op.create_table(
        SCANS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("ecosystem", sa.String(length=16), nullable=True),
        sa.Column("target", sa.String(length=500), nullable=False),
        sa.Column("version", sa.String(length=200), nullable=True),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("risk", sa.Integer(), nullable=False),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.Column("origin", sa.String(length=64), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "target_type IN ('model', 'package', 'file', 'text')", name="ck_ai_scans_target_type"
        ),
        sa.CheckConstraint(
            "verdict IN ('malicious', 'suspicious', 'clean', 'not_found', 'unsupported', 'error')",
            name="ck_ai_scans_verdict",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_scans_tenant_id", SCANS, ["tenant_id"])
    op.create_index("ix_ai_scans_tenant_created", SCANS, ["tenant_id", "created_at"])
    op.create_index("ix_ai_scans_tenant_target", SCANS, ["tenant_id", "target_type", "target"])

    # Row-level security, exactly as for the core tables (see 0001).
    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (WATCH, SCANS):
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
    op.drop_table(SCANS)
    op.drop_table(WATCH)

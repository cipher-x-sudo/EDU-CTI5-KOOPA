"""takedown requests + events; tenant contact settings; alert kind takedown_overdue

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-16 17:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUESTS = "takedown_requests"
EVENTS = "takedown_events"


def upgrade() -> None:
    op.add_column(
        "tenants",
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )

    op.create_table(
        REQUESTS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=True),
        sa.Column("reference", sa.String(length=32), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column("provider_kind", sa.String(length=32), nullable=False),
        sa.Column("provider_name", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("abuse_contact", sa.Text(), nullable=False, server_default=""),
        sa.Column("contact_source", sa.String(length=32), nullable=False, server_default="manual"),
        sa.Column("send_mode", sa.String(length=16), nullable=False, server_default="email"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="draft"),
        sa.Column("report_subject", sa.Text(), nullable=False, server_default=""),
        sa.Column("report_body", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "candidates",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("sla_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("follow_up_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_follow_up_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("down_streak", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_by", sa.String(length=200), nullable=True),
        sa.Column("approved_by", sa.String(length=200), nullable=True),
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
        sa.CheckConstraint(
            "target_type IN ('domain', 'url', 'social', 'app', 'other')",
            name="ck_takedown_requests_target_type",
        ),
        sa.CheckConstraint(
            "reason IN ('phishing', 'trademark', 'impersonation', 'malware', 'fraud')",
            name="ck_takedown_requests_reason",
        ),
        sa.CheckConstraint(
            "provider_kind IN ('registrar', 'hosting', 'platform', 'cert_authority', 'other')",
            name="ck_takedown_requests_provider_kind",
        ),
        sa.CheckConstraint(
            "contact_source IN ('rdap', 'manual', 'platform-directory')",
            name="ck_takedown_requests_contact_source",
        ),
        sa.CheckConstraint(
            "send_mode IN ('email', 'manual')",
            name="ck_takedown_requests_send_mode",
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'approved', 'submitted', 'acknowledged', "
            "'taken_down', 'rejected', 'failed', 'withdrawn')",
            name="ck_takedown_requests_status",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "reference", name="uq_takedown_requests_reference"),
    )
    op.create_index("ix_takedown_requests_tenant_id", REQUESTS, ["tenant_id"])
    op.create_index("ix_takedown_requests_finding_id", REQUESTS, ["finding_id"])
    op.create_index("ix_takedown_requests_status", REQUESTS, ["status"])
    op.create_index("ix_takedown_requests_sla_due_at", REQUESTS, ["sla_due_at"])
    op.create_index("ix_takedown_requests_next_follow_up_at", REQUESTS, ["next_follow_up_at"])

    op.create_table(
        EVENTS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("takedown_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=200), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["takedown_id"], [f"{REQUESTS}.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_takedown_events_tenant_id", EVENTS, ["tenant_id"])
    op.create_index("ix_takedown_events_takedown_id", EVENTS, ["takedown_id"])

    # Allow takedown_overdue on alert deliveries / rule change_kinds (text arrays — no CK change
    # needed for rules; deliveries kind check must be widened).
    op.drop_constraint("ck_alert_deliveries_kind", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "ck_alert_deliveries_kind",
        "alert_deliveries",
        "kind IN ('created', 'escalated', 'reopened', 'test', 'rate_limit', 'takedown_overdue')",
    )

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (REQUESTS, EVENTS):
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
    op.drop_constraint("ck_alert_deliveries_kind", "alert_deliveries", type_="check")
    op.create_check_constraint(
        "ck_alert_deliveries_kind",
        "alert_deliveries",
        "kind IN ('created', 'escalated', 'reopened', 'test', 'rate_limit')",
    )
    op.drop_table(EVENTS)
    op.drop_table(REQUESTS)
    op.drop_column("tenants", "settings")

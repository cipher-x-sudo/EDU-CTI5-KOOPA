"""surface module: hosts, services, exposures, audit, feed state

Revision ID: 8001
Revises: 0001
Create Date: 2026-12-17 14:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("surface",)
depends_on: str | Sequence[str] | None = None

HOSTS = "surface_hosts"
SERVICES = "surface_services"
EXPOSURES = "surface_exposures"
AUDIT = "surface_audit_events"
STATE = "surface_feed_state"

CATEGORIES = (
    "new-subdomain",
    "exposed-service",
    "vulnerable-service",
    "misconfiguration",
    "email-security",
    "certificate-issue",
    "subdomain-takeover-candidate",
)


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    cats = ", ".join(f"'{c}'" for c in CATEGORIES)
    op.create_table(
        HOSTS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("fqdn", sa.String(length=255), nullable=False),
        sa.Column("root_domain", sa.String(length=255), nullable=False),
        sa.Column("addresses", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("sources", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("matched_asset_id", sa.Uuid(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["matched_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "fqdn", name="uq_surface_hosts_fqdn"),
    )
    op.create_index("ix_surface_hosts_tenant_id", HOSTS, ["tenant_id"])
    op.create_index("ix_surface_hosts_tenant_root", HOSTS, ["tenant_id", "root_domain"])
    op.create_index("ix_surface_hosts_tenant_stale", HOSTS, ["tenant_id", "stale"])

    op.create_table(
        SERVICES,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.Uuid(), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("scheme", sa.String(length=16), nullable=False, server_default="https"),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("server_header", sa.String(length=256), nullable=False, server_default=""),
        sa.Column("technologies", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("tls", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("redirect_chain", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["host_id"], [f"{HOSTS}.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "host_id", "url", name="uq_surface_services_host_url"),
    )
    op.create_index("ix_surface_services_tenant_id", SERVICES, ["tenant_id"])
    op.create_index("ix_surface_services_host", SERVICES, ["tenant_id", "host_id"])

    op.create_table(
        EXPOSURES,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("host_id", sa.Uuid(), nullable=True),
        sa.Column("service_id", sa.Uuid(), nullable=True),
        sa.Column("cve_id", sa.String(length=32), nullable=True),
        sa.Column("in_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("epss", sa.Float(), nullable=True),
        sa.Column("signals", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("matched_asset_id", sa.Uuid(), nullable=True),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(f"category IN ({cats})", name="ck_surface_exposures_category"),
        sa.ForeignKeyConstraint(["host_id"], [f"{HOSTS}.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["service_id"], [f"{SERVICES}.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["matched_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_surface_exposures_fingerprint"),
    )
    op.create_index("ix_surface_exposures_tenant_id", EXPOSURES, ["tenant_id"])
    op.create_index("ix_surface_exposures_tenant_category", EXPOSURES, ["tenant_id", "category"])
    op.create_index("ix_surface_exposures_tenant_observed", EXPOSURES, ["tenant_id", "observed_at"])
    op.create_index("ix_surface_exposures_host", EXPOSURES, ["tenant_id", "host_id"])

    op.create_table(
        AUDIT,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("api_key_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("attestation", sa.Text(), nullable=False, server_default=""),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "action IN ('authorize', 'revoke')", name="ck_surface_audit_events_action"
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["api_key_id"], ["api_keys.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_surface_audit_events_tenant_id", AUDIT, ["tenant_id"])
    op.create_index("ix_surface_audit_asset", AUDIT, ["tenant_id", "asset_id"])

    op.create_table(
        STATE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("high_water", sa.String(length=128), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "source", name="uq_surface_feed_state_source"),
    )
    op.create_index("ix_surface_feed_state_tenant_id", STATE, ["tenant_id"])

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (HOSTS, SERVICES, EXPOSURES, AUDIT, STATE):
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
    op.drop_table(STATE)
    op.drop_table(AUDIT)
    op.drop_table(EXPOSURES)
    op.drop_table(SERVICES)
    op.drop_table(HOSTS)

"""identity module: identity_exposures, identity_audit_events

Revision ID: 6001
Revises: 0001
Create Date: 2026-12-17 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "6001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("identity",)
depends_on: str | Sequence[str] | None = None

EXPOSURES = "identity_exposures"
AUDIT = "identity_audit_events"

CATEGORIES = (
    "leaked-credential",
    "infostealer-infection",
    "session-cookie-exposure",
    "breach-exposure",
    "secret-leak",
    "vip-exposure",
)


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    cats = ", ".join(f"'{c}'" for c in CATEGORIES)
    op.create_table(
        EXPOSURES,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("person_key", sa.String(length=64), nullable=True),
        sa.Column("email_masked", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("username_masked", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("email_cipher", sa.Text(), nullable=True),
        sa.Column("username_cipher", sa.Text(), nullable=True),
        sa.Column("password_masked", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("password_hash", sa.String(length=64), nullable=True),
        sa.Column("password_meta", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("service_url", sa.String(length=2048), nullable=True),
        sa.Column("service_domain", sa.String(length=255), nullable=True),
        sa.Column("cookies", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("has_live_cookie", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("signals", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("matched_asset_id", sa.Uuid(), nullable=True),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(f"category IN ({cats})", name="ck_identity_exposures_category"),
        sa.ForeignKeyConstraint(["matched_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_identity_exposures_fingerprint"),
    )
    op.create_index("ix_identity_exposures_tenant_id", EXPOSURES, ["tenant_id"])
    op.create_index("ix_identity_exposures_tenant_category", EXPOSURES, ["tenant_id", "category"])
    op.create_index(
        "ix_identity_exposures_tenant_observed", EXPOSURES, ["tenant_id", "observed_at"]
    )
    op.create_index("ix_identity_exposures_person_key", EXPOSURES, ["tenant_id", "person_key"])
    op.create_index(
        "ix_identity_exposures_password_hash", EXPOSURES, ["tenant_id", "password_hash"]
    )

    op.create_table(
        AUDIT,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("exposure_id", sa.Uuid(), nullable=False),
        sa.Column("api_key_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "action IN ('reveal_email', 'reveal_username')", name="ck_identity_audit_events_action"
        ),
        sa.ForeignKeyConstraint(["exposure_id"], ["identity_exposures.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["api_key_id"], ["api_keys.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_identity_audit_events_tenant_id", AUDIT, ["tenant_id"])
    op.create_index("ix_identity_audit_events_exposure", AUDIT, ["exposure_id"])

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (EXPOSURES, AUDIT):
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
    op.drop_table(AUDIT)
    op.drop_table(EXPOSURES)

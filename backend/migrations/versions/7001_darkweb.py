"""darkweb module: darkweb_mentions, darkweb_feed_state

Revision ID: 7001
Revises: 0001
Create Date: 2026-12-17 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "7001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("darkweb",)
depends_on: str | Sequence[str] | None = None

MENTIONS = "darkweb_mentions"
STATE = "darkweb_feed_state"

CATEGORIES = (
    "ransomware-victim",
    "vendor-breach",
    "data-leak-mention",
    "darkweb-chatter",
)


def _created() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    cats = ", ".join(f"'{c}'" for c in CATEGORIES)
    op.create_table(
        MENTIONS,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("group_name", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("victim_name", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("victim_domain", sa.String(length=255), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("snippet", sa.Text(), nullable=False, server_default=""),
        sa.Column("leak_url", sa.String(length=2048), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0"),
        sa.Column("match_kind", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("suspicious", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("signals", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("matched_asset_id", sa.Uuid(), nullable=True),
        sa.Column("finding_id", sa.Uuid(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        _created(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(f"category IN ({cats})", name="ck_darkweb_mentions_category"),
        sa.ForeignKeyConstraint(["matched_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_darkweb_mentions_fingerprint"),
    )
    op.create_index("ix_darkweb_mentions_tenant_id", MENTIONS, ["tenant_id"])
    op.create_index("ix_darkweb_mentions_tenant_category", MENTIONS, ["tenant_id", "category"])
    op.create_index("ix_darkweb_mentions_tenant_observed", MENTIONS, ["tenant_id", "observed_at"])
    op.create_index("ix_darkweb_mentions_group", MENTIONS, ["tenant_id", "group_name"])

    op.create_table(
        STATE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("high_water", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "source", name="uq_darkweb_feed_state_source"),
    )
    op.create_index("ix_darkweb_feed_state_tenant_id", STATE, ["tenant_id"])

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (MENTIONS, STATE):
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
    op.drop_table(MENTIONS)

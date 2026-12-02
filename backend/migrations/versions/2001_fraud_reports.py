"""fraud module: fraud_reports

Revision ID: 2001
Revises: 0001
Create Date: 2026-12-02 10:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "2001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("fraud",)
depends_on: str | Sequence[str] | None = None

TABLE = "fraud_reports"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("channel", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("external_id", sa.String(length=128), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("reporter_hash", sa.String(length=64), nullable=True),
        sa.Column("raw_text", sa.Text(), nullable=False),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("entities", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("numbers", postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column("scam_label", sa.String(length=32), nullable=True),
        sa.Column("scam_score", sa.Float(), nullable=False),
        sa.Column("matched_asset_id", sa.Uuid(), nullable=True),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "channel IN ('call', 'sms', 'whatsapp', 'telegram', 'facebook', 'web', 'other')",
            name="ck_fraud_reports_channel",
        ),
        sa.CheckConstraint(
            "scam_label IN ('prize-lottery', 'govt-aid', 'account-block-kyc', 'otp-theft', 'helpline-impersonation', 'job-investment', 'delivery-parcel', 'romance-other')",
            name="ck_fraud_reports_scam_label",
        ),
        sa.CheckConstraint("char_length(raw_text) <= 10000", name="ck_fraud_reports_text_len"),
        sa.CheckConstraint("scam_score BETWEEN 0 AND 1", name="ck_fraud_reports_score"),
        sa.ForeignKeyConstraint(["matched_asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_fraud_reports_fingerprint"),
    )
    op.create_index("ix_fraud_reports_tenant_id", TABLE, ["tenant_id"])
    op.create_index("ix_fraud_reports_scam_label", TABLE, ["scam_label"])
    op.create_index("ix_fraud_reports_tenant_reported", TABLE, ["tenant_id", "reported_at"])
    op.create_index("ix_fraud_reports_numbers", TABLE, ["numbers"], postgresql_using="gin")
    op.create_index(
        "ix_fraud_reports_entities",
        TABLE,
        ["entities"],
        postgresql_using="gin",
        postgresql_ops={"entities": "jsonb_path_ops"},
    )

    # Row-level security, exactly as for the core tables (see 0001).
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {TABLE} "
        "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
        "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
    )

    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    op.execute(
        f"""
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{app_role}') THEN
            GRANT SELECT, INSERT, UPDATE, DELETE ON {TABLE} TO {app_role};
          END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.drop_table(TABLE)

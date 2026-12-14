"""detection module: detection_rules, detection_coverage

Revision ID: 4001
Revises: 0001
Create Date: 2026-12-02 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "4001"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = ("detection",)
depends_on: str | Sequence[str] | None = None

RULES = "detection_rules"
COVERAGE = "detection_coverage"


def _timestamps() -> list[sa.Column]:
    return [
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
    ]


def upgrade() -> None:
    op.create_table(
        RULES,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("format", sa.String(length=8), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("level", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("scope", sa.String(length=200), nullable=False),
        sa.Column("origin", sa.String(length=64), nullable=False),
        sa.Column("techniques", postgresql.ARRAY(sa.String(length=16)), nullable=False),
        sa.Column("indicator_count", sa.Integer(), nullable=False),
        sa.Column("finding_ids", postgresql.ARRAY(sa.Uuid()), nullable=False),
        sa.Column("entity_ids", postgresql.ARRAY(sa.Uuid()), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        *_timestamps(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "format IN ('sigma', 'yara', 'kql', 'spl')", name="ck_detection_rules_format"
        ),
        sa.CheckConstraint(
            "status IN ('experimental', 'test', 'stable', 'deprecated', 'disabled')",
            name="ck_detection_rules_status",
        ),
        sa.CheckConstraint(
            "level IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_detection_rules_level",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "format", "rule_id", name="uq_detection_rules_rule"),
    )
    op.create_index("ix_detection_rules_tenant_id", RULES, ["tenant_id"])
    op.create_index("ix_detection_rules_tenant_updated", RULES, ["tenant_id", "updated_at"])
    op.create_index(
        "ix_detection_rules_finding_ids", RULES, ["finding_ids"], postgresql_using="gin"
    )
    op.create_index("ix_detection_rules_techniques", RULES, ["techniques"], postgresql_using="gin")

    op.create_table(
        COVERAGE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("rule_name", sa.String(length=300), nullable=False),
        *_timestamps(),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "technique_id ~ '^T[0-9]{4}([.][0-9]{3})?$'", name="ck_detection_coverage_technique"
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "technique_id", "source", "rule_name", name="uq_detection_coverage_entry"
        ),
    )
    op.create_index("ix_detection_coverage_tenant_id", COVERAGE, ["tenant_id"])
    op.create_index(
        "ix_detection_coverage_tenant_technique", COVERAGE, ["tenant_id", "technique_id"]
    )

    # Row-level security, exactly as for the core tables (see 0001).
    app_role = op.get_context().config.attributes.get("app_role", "koopa_app")
    for table in (RULES, COVERAGE):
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
    op.drop_table(COVERAGE)
    op.drop_table(RULES)

"""Add findings.tlp for export marking (TLP:RED never leaves KOOPA).

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-16 19:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("tlp", sa.String(length=16), nullable=False, server_default="amber"),
    )
    op.create_check_constraint(
        "ck_findings_tlp",
        "findings",
        "tlp IN ('clear', 'green', 'amber', 'amber+strict', 'red')",
    )
    op.create_index("ix_findings_tlp", "findings", ["tlp"])


def downgrade() -> None:
    op.drop_index("ix_findings_tlp", table_name="findings")
    op.drop_constraint("ck_findings_tlp", "findings", type_="check")
    op.drop_column("findings", "tlp")

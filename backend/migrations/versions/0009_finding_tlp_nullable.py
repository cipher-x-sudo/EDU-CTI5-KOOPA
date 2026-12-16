"""Make findings.tlp nullable so NULL means \"use tenant default\".

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-16 19:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Drop NOT NULL + server default so tenant sharing.default_tlp can apply.
    op.alter_column(
        "findings",
        "tlp",
        existing_type=sa.String(length=16),
        nullable=True,
        server_default=None,
    )
    # Prior revision stamped every row as 'amber'; treat that as \"unset\".
    # Explicit overrides (green/clear/amber+strict/red) and intentional amber
    # set after this revision stay as written values.
    op.execute("UPDATE findings SET tlp = NULL WHERE tlp = 'amber'")


def downgrade() -> None:
    op.execute("UPDATE findings SET tlp = 'amber' WHERE tlp IS NULL")
    op.alter_column(
        "findings",
        "tlp",
        existing_type=sa.String(length=16),
        nullable=False,
        server_default="amber",
    )

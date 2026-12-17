"""surface_hosts.cname_chain for third-party CNAME active-scan gating

Revision ID: 8002
Revises: 8001
Create Date: 2026-12-17 15:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8002"
down_revision: str | None = "8001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "surface_hosts",
        sa.Column(
            "cname_chain",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("surface_hosts", "cname_chain")

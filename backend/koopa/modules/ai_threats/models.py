"""AI Threats tables. Created by migration ``5001`` (tenant-owned, row-level security)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin

ECOSYSTEMS = ("pypi", "npm", "huggingface")
TARGET_TYPES = ("model", "package", "file", "text")
VERDICTS = ("malicious", "suspicious", "clean", "not_found", "unsupported", "error")


def _in(table: str, column: str, values) -> CheckConstraint:
    listed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({listed})", name=f"ck_{table}_{column}")


class AIWatchItem(TenantMixin, Base):
    """A model repository or package the tenant uses (its AI supply chain).

    Watched packages are checked for typosquats; watched models are rescanned for
    malicious files, custom code and model-card injection.
    """

    __tablename__ = "ai_watch_items"
    __table_args__ = (
        UniqueConstraint("tenant_id", "ecosystem", "name", name="uq_ai_watch_items_name"),
        _in("ai_watch_items", "ecosystem", ECOSYSTEMS),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    ecosystem: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(300))
    notes: Mapped[str] = mapped_column(Text, default="")
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_verdict: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    @property
    def kind(self) -> str:
        return "model" if self.ecosystem == "huggingface" else "package"


class AIScan(TenantMixin, Base):
    """One scan result (model repo, package, uploaded file or text) with its full report."""

    __tablename__ = "ai_scans"
    __table_args__ = (
        _in("ai_scans", "target_type", TARGET_TYPES),
        _in("ai_scans", "verdict", VERDICTS),
        Index("ix_ai_scans_tenant_created", "tenant_id", "created_at"),
        Index("ix_ai_scans_tenant_target", "tenant_id", "target_type", "target"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    target_type: Mapped[str] = mapped_column(String(16))
    ecosystem: Mapped[str | None] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(500))
    version: Mapped[str | None] = mapped_column(String(200))
    verdict: Mapped[str] = mapped_column(String(16))
    risk: Mapped[int] = mapped_column(Integer, default=0)
    report: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    finding_id: Mapped[uuid.UUID | None] = mapped_column()
    origin: Mapped[str] = mapped_column(String(64), default="api")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

"""Alert channels, rules and delivery log (tenant-owned, RLS via migration 0004/0005)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow

CHANNEL_TYPES = ("webhook", "slack", "email")
DELIVERY_STATUSES = ("queued", "sent", "failed", "suppressed")
CHANGE_KINDS = ("created", "escalated", "reopened")


class AlertChannel(TenantMixin, Base):
    __tablename__ = "alert_channels"
    __table_args__ = (
        CheckConstraint(
            "type IN ('webhook', 'slack', 'email')",
            name="ck_alert_channels_type",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    type: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(200))
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)  # non-secret fields
    secrets: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)  # Fernet ciphertext
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AlertRule(TenantMixin, Base):
    __tablename__ = "alert_rules"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    modules: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)
    change_kinds: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    channel_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class AlertDelivery(TenantMixin, Base):
    __tablename__ = "alert_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "channel_id",
            "dedupe",
            name="uq_alert_deliveries_dedupe",
        ),
        CheckConstraint(
            "status IN ('queued', 'sent', 'failed', 'suppressed')",
            name="ck_alert_deliveries_status",
        ),
        CheckConstraint(
            "kind IN ('created', 'escalated', 'reopened', 'test', 'rate_limit', "
            "'takedown_overdue', 'takedown_follow_up')",
            name="ck_alert_deliveries_kind",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    channel_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("alert_channels.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(32))
    dedupe: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    payload_summary: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow
    )

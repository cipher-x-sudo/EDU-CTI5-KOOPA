"""Takedown requests and append-only timeline events."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow

TARGET_TYPES = ("domain", "url", "social", "app", "other")
REASONS = ("phishing", "trademark", "impersonation", "malware", "fraud")
PROVIDER_KINDS = ("registrar", "hosting", "platform", "cert_authority", "other")
CONTACT_SOURCES = ("rdap", "manual", "platform-directory")
SEND_MODES = ("email", "manual")
STATUSES = (
    "draft",
    "approved",
    "submitted",
    "acknowledged",
    "taken_down",
    "rejected",
    "failed",
    "withdrawn",
)


class TakedownRequest(TenantMixin, Base):
    __tablename__ = "takedown_requests"
    __table_args__ = (
        UniqueConstraint("tenant_id", "reference", name="uq_takedown_requests_reference"),
        CheckConstraint(
            "target_type IN ('domain', 'url', 'social', 'app', 'other')",
            name="ck_takedown_requests_target_type",
        ),
        CheckConstraint(
            "reason IN ('phishing', 'trademark', 'impersonation', 'malware', 'fraud')",
            name="ck_takedown_requests_reason",
        ),
        CheckConstraint(
            "provider_kind IN ('registrar', 'hosting', 'platform', 'cert_authority', 'other')",
            name="ck_takedown_requests_provider_kind",
        ),
        CheckConstraint(
            "contact_source IN ('rdap', 'manual', 'platform-directory')",
            name="ck_takedown_requests_contact_source",
        ),
        CheckConstraint(
            "send_mode IN ('email', 'manual')",
            name="ck_takedown_requests_send_mode",
        ),
        CheckConstraint(
            "status IN ('draft', 'approved', 'submitted', 'acknowledged', "
            "'taken_down', 'rejected', 'failed', 'withdrawn')",
            name="ck_takedown_requests_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("cases.id", ondelete="SET NULL"), nullable=True
    )
    reference: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(Text)
    target_type: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))
    provider_kind: Mapped[str] = mapped_column(String(32), default="other")
    provider_name: Mapped[str] = mapped_column(String(200), default="")
    abuse_contact: Mapped[str] = mapped_column(Text, default="")
    contact_source: Mapped[str] = mapped_column(String(32), default="manual")
    send_mode: Mapped[str] = mapped_column(String(16), default="email")
    status: Mapped[str] = mapped_column(String(32), default="draft", index=True)
    report_subject: Mapped[str] = mapped_column(Text, default="")
    report_body: Mapped[str] = mapped_column(Text, default="")
    candidates: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    sla_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    follow_up_count: Mapped[int] = mapped_column(Integer, default=0)
    next_follow_up_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    down_streak: Mapped[int] = mapped_column(Integer, default=0)
    next_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_check_status: Mapped[str | None] = mapped_column(String(16))  # up|down|unknown
    first_down_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    recheck_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(200))
    approved_by: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class TakedownEvent(TenantMixin, Base):
    __tablename__ = "takedown_events"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    takedown_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("takedown_requests.id", ondelete="CASCADE"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(64))
    actor: Mapped[str | None] = mapped_column(String(200))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=utcnow
    )

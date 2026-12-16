"""Dark Web tables. Migration ``7001`` (branch label ``darkweb``)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow

CATEGORIES: tuple[str, ...] = (
    "ransomware-victim",
    "vendor-breach",
    "data-leak-mention",
    "darkweb-chatter",
)


class DarkwebMention(TenantMixin, Base):
    """A metadata-only dark-web / ransomware mention matched to the tenant."""

    __tablename__ = "darkweb_mentions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint", name="uq_darkweb_mentions_fingerprint"),
        CheckConstraint(
            "category IN (" + ", ".join(f"'{c}'" for c in CATEGORIES) + ")",
            name="ck_darkweb_mentions_category",
        ),
        Index("ix_darkweb_mentions_tenant_category", "tenant_id", "category"),
        Index("ix_darkweb_mentions_tenant_observed", "tenant_id", "observed_at"),
        Index("ix_darkweb_mentions_group", "tenant_id", "group_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    category: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    group_name: Mapped[str] = mapped_column(String(128), default="")
    victim_name: Mapped[str] = mapped_column(String(512), default="")
    victim_domain: Mapped[str | None] = mapped_column(String(255))
    title: Mapped[str] = mapped_column(String(512), default="")
    snippet: Mapped[str] = mapped_column(Text, default="")
    leak_url: Mapped[str | None] = mapped_column(String(2048))
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    match_kind: Mapped[str] = mapped_column(String(32), default="")
    suspicious: Mapped[bool] = mapped_column(Boolean, default=False)
    signals: Mapped[dict[str, Any]] = mapped_column(default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    matched_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL")
    )
    observed_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DarkwebFeedState(TenantMixin, Base):
    """Per-tenant high-water mark for incremental feed collection."""

    __tablename__ = "darkweb_feed_state"
    __table_args__ = (UniqueConstraint("tenant_id", "source", name="uq_darkweb_feed_state_source"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(64))
    high_water: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=utcnow)

"""Fraud module tables. Created by migration ``2001`` (tenant-owned, row-level security)."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow
from koopa.modules.fraud.classify import LABELS

MAX_TEXT = 10_000  # characters kept per report


class Channel(StrEnum):
    CALL = "call"
    SMS = "sms"
    WHATSAPP = "whatsapp"
    TELEGRAM = "telegram"
    FACEBOOK = "facebook"
    WEB = "web"
    OTHER = "other"


def _in(column: str, values: list[str]) -> CheckConstraint:
    listed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({listed})", name=f"ck_fraud_reports_{column}")


class FraudReport(TenantMixin, Base):
    """A scam complaint (a victim's report or an imported complaint record).

    ``raw_text`` is stored *redacted*: CNICs, card numbers and one-time codes of the
    victim are masked before the row is written. ``reporter_hash`` is a keyed hash of
    the reporter's identifier, never the identifier itself.
    """

    __tablename__ = "fraud_reports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint", name="uq_fraud_reports_fingerprint"),
        _in("channel", [c.value for c in Channel]),
        _in("scam_label", list(LABELS)),
        CheckConstraint(f"char_length(raw_text) <= {MAX_TEXT}", name="ck_fraud_reports_text_len"),
        CheckConstraint("scam_score BETWEEN 0 AND 1", name="ck_fraud_reports_score"),
        Index("ix_fraud_reports_numbers", "numbers", postgresql_using="gin"),
        Index("ix_fraud_reports_tenant_reported", "tenant_id", "reported_at"),
        Index(
            "ix_fraud_reports_entities",
            "entities",
            postgresql_using="gin",
            postgresql_ops={"entities": "jsonb_path_ops"},
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    channel: Mapped[str] = mapped_column(String(16), default=Channel.OTHER)
    source: Mapped[str] = mapped_column(String(64), default="api")
    external_id: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(64))
    reporter_hash: Mapped[str | None] = mapped_column(String(64))
    raw_text: Mapped[str] = mapped_column(Text, default="")
    language: Mapped[str] = mapped_column(String(8), default="unknown")
    entities: Mapped[dict[str, Any]] = mapped_column(default=dict)
    numbers: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    scam_label: Mapped[str | None] = mapped_column(String(32), index=True)
    scam_score: Mapped[float] = mapped_column(Float, default=0.0)
    matched_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    reported_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

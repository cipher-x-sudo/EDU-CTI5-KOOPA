"""Identity module tables. Created by migration ``6001`` (tenant-owned, row-level security)."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow

CATEGORIES: tuple[str, ...] = (
    "leaked-credential",
    "infostealer-infection",
    "session-cookie-exposure",
    "breach-exposure",
    "secret-leak",
    "vip-exposure",
)


class AuditAction(StrEnum):
    REVEAL_EMAIL = "reveal_email"
    REVEAL_USERNAME = "reveal_username"


def _cat_check() -> CheckConstraint:
    listed = ", ".join(f"'{c}'" for c in CATEGORIES)
    return CheckConstraint(f"category IN ({listed})", name="ck_identity_exposures_category")


class IdentityExposure(TenantMixin, Base):
    """A stored identity exposure row (credentials, stealer artefact or leak signal)."""

    __tablename__ = "identity_exposures"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint", name="uq_identity_exposures_fingerprint"),
        _cat_check(),
        Index("ix_identity_exposures_tenant_category", "tenant_id", "category"),
        Index("ix_identity_exposures_tenant_observed", "tenant_id", "observed_at"),
        Index("ix_identity_exposures_person_key", "tenant_id", "person_key"),
        Index("ix_identity_exposures_password_hash", "tenant_id", "password_hash"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    category: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    person_key: Mapped[str | None] = mapped_column(String(64))
    email_masked: Mapped[str] = mapped_column(String(320), default="")
    username_masked: Mapped[str] = mapped_column(String(320), default="")
    email_cipher: Mapped[str | None] = mapped_column(Text)
    username_cipher: Mapped[str | None] = mapped_column(Text)
    password_masked: Mapped[str] = mapped_column(String(64), default="")
    password_hash: Mapped[str | None] = mapped_column(String(64))
    password_meta: Mapped[dict[str, Any]] = mapped_column(default=dict)
    service_url: Mapped[str | None] = mapped_column(String(2048))
    service_domain: Mapped[str | None] = mapped_column(String(255))
    cookies: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    has_live_cookie: Mapped[bool] = mapped_column(Boolean, default=False)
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


class IdentityAuditEvent(TenantMixin, Base):
    """Audited reveal of Fernet-protected identity fields."""

    __tablename__ = "identity_audit_events"
    __table_args__ = (
        CheckConstraint(
            "action IN ('reveal_email', 'reveal_username')",
            name="ck_identity_audit_events_action",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    exposure_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("identity_exposures.id", ondelete="CASCADE")
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("api_keys.id", ondelete="CASCADE")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

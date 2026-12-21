"""Attack Surface tables. Migration ``8001`` (branch label ``surface``)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin, utcnow

CATEGORIES: tuple[str, ...] = (
    "new-subdomain",
    "exposed-service",
    "vulnerable-service",
    "misconfiguration",
    "email-security",
    "certificate-issue",
    "subdomain-takeover-candidate",
)


class AuditAction(StrEnum):
    AUTHORIZE = "authorize"
    REVOKE = "revoke"


def _cat_check() -> CheckConstraint:
    listed = ", ".join(f"'{c}'" for c in CATEGORIES)
    return CheckConstraint(f"category IN ({listed})", name="ck_surface_exposures_category")


class SurfaceHost(TenantMixin, Base):
    """Discovered hostname (subdomain) belonging to a tenant root domain."""

    __tablename__ = "surface_hosts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fqdn", name="uq_surface_hosts_fqdn"),
        Index("ix_surface_hosts_tenant_root", "tenant_id", "root_domain"),
        Index("ix_surface_hosts_tenant_stale", "tenant_id", "stale"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    fqdn: Mapped[str] = mapped_column(String(255))
    root_domain: Mapped[str] = mapped_column(String(255))
    addresses: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    cname_chain: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    stale: Mapped[bool] = mapped_column(Boolean, default=False)
    sources: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    matched_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class SurfaceService(TenantMixin, Base):
    """HTTP/TLS service observed on a host."""

    __tablename__ = "surface_services"
    __table_args__ = (
        UniqueConstraint("tenant_id", "host_id", "url", name="uq_surface_services_host_url"),
        Index("ix_surface_services_host", "tenant_id", "host_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    host_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("surface_hosts.id", ondelete="CASCADE"))
    url: Mapped[str] = mapped_column(String(2048))
    port: Mapped[int | None] = mapped_column(Integer)
    scheme: Mapped[str] = mapped_column(String(16), default="https")
    status_code: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(512), default="")
    server_header: Mapped[str] = mapped_column(String(256), default="")
    technologies: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    tls: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    redirect_chain: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class SurfaceExposure(TenantMixin, Base):
    """A prioritised exposure (CVE, misconfig, email issue, etc.)."""

    __tablename__ = "surface_exposures"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint", name="uq_surface_exposures_fingerprint"),
        _cat_check(),
        Index("ix_surface_exposures_tenant_category", "tenant_id", "category"),
        Index("ix_surface_exposures_tenant_observed", "tenant_id", "observed_at"),
        Index("ix_surface_exposures_host", "tenant_id", "host_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    category: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(512), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    host_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("surface_hosts.id", ondelete="SET NULL")
    )
    service_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("surface_services.id", ondelete="SET NULL")
    )
    cve_id: Mapped[str | None] = mapped_column(String(32))
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    epss: Mapped[float | None] = mapped_column(Float)
    signals: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    matched_asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL")
    )
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL")
    )
    observed_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class SurfaceAuditEvent(TenantMixin, Base):
    """Audited grant or revocation of active-scan permission."""

    __tablename__ = "surface_audit_events"
    __table_args__ = (
        CheckConstraint("action IN ('authorize', 'revoke')", name="ck_surface_audit_events_action"),
        Index("ix_surface_audit_asset", "tenant_id", "asset_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("api_keys.id", ondelete="CASCADE")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(16))
    attestation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class SurfaceFeedState(TenantMixin, Base):
    """Per-tenant high-water marks for incremental collectors."""

    __tablename__ = "surface_feed_state"
    __table_args__ = (UniqueConstraint("tenant_id", "source", name="uq_surface_feed_state_source"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(64))
    high_water: Mapped[str | None] = mapped_column(String(128))
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=utcnow)

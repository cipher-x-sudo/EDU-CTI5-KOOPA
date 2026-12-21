"""SQLAlchemy data model of the CTI core.

All tenant-owned tables carry ``tenant_id`` and are protected by row-level security
(see the initial migration). ``tenants`` and ``api_keys`` are global tables.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from koopa.core.models.enums import (
    TLP,
    AssetType,
    CaseStatus,
    EntityType,
    FindingStatus,
    Module,
    Role,
    Severity,
)

__all__ = [
    "ApiKey",
    "Asset",
    "AssetType",
    "Base",
    "Case",
    "CaseStatus",
    "CollectorRun",
    "CollectorSchedule",
    "Entity",
    "EntityType",
    "Finding",
    "FindingEntity",
    "Membership",
    "FindingStatus",
    "Module",
    "Relationship",
    "Role",
    "Severity",
    "TLP",
    "Tenant",
    "TENANT_TABLES",
    "User",
    "UserSession",
]


def utcnow() -> datetime:
    return datetime.now(UTC)


def _enum_check(column: str, enum: type) -> CheckConstraint:
    values = ", ".join(f"'{v.value}'" for v in enum)
    return CheckConstraint(f"{column} IN ({values})", name=f"ck_%(table_name)s_{column}")


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSONB, datetime: DateTime(timezone=True)}


class TenantMixin:
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), index=True
    )


# ---------------------------------------------------------------- global tables


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    # Optional keys: contact_name, contact_email (takedown sender identity).
    settings: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ApiKey(TenantMixin, Base):
    __tablename__ = "api_keys"
    __table_args__ = (_enum_check("role", Role),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200))
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16), default=Role.ANALYST)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class User(Base):
    """A person who signs in with email + password. Workspaces come from ``Membership``."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True)  # stored lower-case
    name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    # Platform admins create/delete workspaces and may open any of them as admin.
    is_platform_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_login_at: Mapped[datetime | None]
    disabled_at: Mapped[datetime | None]


class Membership(TenantMixin, Base):
    """A user's role in one workspace (tenant). Global table: read across tenants at login."""

    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "tenant_id"),
        _enum_check("role", Role),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String(16), default=Role.ANALYST)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class UserSession(Base):
    """A dashboard sign-in. Only the SHA-256 of the bearer token is stored."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


# ---------------------------------------------------------------- tenant tables


class Asset(TenantMixin, Base):
    """Something the tenant protects. Findings are matched against assets."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "type", "value"),
        _enum_check("type", AssetType),
        CheckConstraint("criticality BETWEEN 1 AND 5", name="ck_assets_criticality"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    type: Mapped[str] = mapped_column(String(32))
    value: Mapped[str] = mapped_column(String(512))
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    criticality: Mapped[int] = mapped_column(Integer, default=3)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Entity(TenantMixin, Base):
    """A node of the intelligence graph: an observable or a STIX domain object."""

    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "type", "key"),
        _enum_check("type", EntityType),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    type: Mapped[str] = mapped_column(String(48), index=True)
    value: Mapped[str] = mapped_column(Text)
    key: Mapped[str] = mapped_column(String(512))  # normalised identity used for dedupe
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    sources: Mapped[dict[str, Any]] = mapped_column(default=dict)  # {source: last_seen_iso}
    sightings: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


class Relationship(TenantMixin, Base):
    """A weighted, typed edge between two entities."""

    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint("tenant_id", "source_id", "target_id", "type"),
        CheckConstraint("source_id <> target_id", name="ck_relationships_no_self_loop"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[str] = mapped_column(String(48))  # STIX relationship type, e.g. resolves-to
    weight: Mapped[float] = mapped_column(Float, default=0.5)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    source: Mapped[str] = mapped_column(String(64))
    count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


class Case(TenantMixin, Base):
    __tablename__ = "cases"
    __table_args__ = (_enum_check("status", CaseStatus), _enum_check("severity", Severity))

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default=CaseStatus.OPEN)
    severity: Mapped[str] = mapped_column(String(16), default=Severity.MEDIUM)
    assignee: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class Finding(TenantMixin, Base):
    """Something that matters to the tenant: produced by the pipeline from observations."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "dedupe_key"),
        _enum_check("module", Module),
        _enum_check("severity", Severity),
        _enum_check("status", FindingStatus),
        _enum_check("tlp", TLP),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_findings_risk_score"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    module: Mapped[str] = mapped_column(String(16), index=True)
    category: Mapped[str] = mapped_column(String(64))  # e.g. lookalike-domain, leaked-credential
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[int] = mapped_column(Integer, index=True)
    confidence: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default=FindingStatus.NEW, index=True)
    # NULL = inherit tenant sharing.default_tlp at export time (never treat as amber).
    tlp: Mapped[str | None] = mapped_column(String(16), default=None, index=True)
    dedupe_key: Mapped[str] = mapped_column(String(128))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    primary_entity_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("entities.id", ondelete="SET NULL")
    )
    case_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("cases.id", ondelete="SET NULL"), index=True
    )
    match: Mapped[dict[str, Any]] = mapped_column(default=dict)  # why it matched an asset
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    risk_factors: Mapped[dict[str, Any]] = mapped_column(default=dict)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class FindingEntity(TenantMixin, Base):
    """Entities that make up a finding's evidence."""

    __tablename__ = "finding_entities"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )


class CollectorSchedule(TenantMixin, Base):
    """Per-tenant enablement and overrides for a registered collector."""

    __tablename__ = "collector_schedules"
    __table_args__ = (
        UniqueConstraint("tenant_id", "collector_name"),
        CheckConstraint(
            "last_status IS NULL OR last_status IN ('ok', 'error', 'running', 'skipped')",
            name="ck_collector_schedules_last_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    collector_name: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(default=True)
    cron: Mapped[str | None] = mapped_column(String(64))  # null → collector default
    config: Mapped[dict[str, Any]] = mapped_column(default=dict)
    run_requested: Mapped[bool] = mapped_column(default=False)
    last_run_at: Mapped[datetime | None]
    last_status: Mapped[str | None] = mapped_column(String(16))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_event_count: Mapped[int | None] = mapped_column(Integer)
    next_run_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class CollectorRun(TenantMixin, Base):
    """One execution of a collector for a tenant (scheduled or manual)."""

    __tablename__ = "collector_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ok', 'error', 'running', 'timeout', 'skipped')",
            name="ck_collector_runs_status",
        ),
        CheckConstraint(
            "trigger IN ('scheduled', 'manual')",
            name="ck_collector_runs_trigger",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    collector_name: Mapped[str] = mapped_column(String(64), index=True)
    trigger: Mapped[str] = mapped_column(String(16), default="scheduled")
    status: Mapped[str] = mapped_column(String(16), default="running")
    event_count: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


# Core tables that 0001 enables RLS on. Later core/module migrations apply RLS themselves
# (do not add new tables here — 0001 would try to alter them before they exist).
TENANT_TABLES = (
    "assets",
    "entities",
    "relationships",
    "cases",
    "findings",
    "finding_entities",
)

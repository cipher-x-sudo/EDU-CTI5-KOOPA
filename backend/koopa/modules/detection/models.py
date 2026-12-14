"""Detection module tables. Created by migration ``4001`` (tenant-owned, row-level security)."""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from koopa.core.models import Base, TenantMixin


class RuleStatus(StrEnum):
    EXPERIMENTAL = "experimental"
    TEST = "test"
    STABLE = "stable"
    DEPRECATED = "deprecated"
    DISABLED = "disabled"


FORMATS = ("sigma", "yara", "kql", "spl")
LEVELS = ("info", "low", "medium", "high", "critical")


def _in(table: str, column: str, values) -> CheckConstraint:
    listed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({listed})", name=f"ck_{table}_{column}")


class DetectionRule(TenantMixin, Base):
    """A generated detection rule (Sigma, YARA, KQL or SPL).

    ``rule_id`` is the deterministic UUIDv5 of the rule (see ``rules.rule_uuid``), unique per
    tenant and format, so regenerating a rule updates it in place. ``fingerprint`` hashes the
    rule's meaning (indicators, techniques, level, text without dates): an unchanged rule is
    not rewritten.
    """

    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("tenant_id", "format", "rule_id", name="uq_detection_rules_rule"),
        _in("detection_rules", "format", FORMATS),
        _in("detection_rules", "status", [s.value for s in RuleStatus]),
        _in("detection_rules", "level", LEVELS),
        Index("ix_detection_rules_tenant_updated", "tenant_id", "updated_at"),
        Index("ix_detection_rules_finding_ids", "finding_ids", postgresql_using="gin"),
        Index("ix_detection_rules_techniques", "techniques", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    format: Mapped[str] = mapped_column(String(8))
    rule_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(300))
    content: Mapped[str] = mapped_column(Text)
    level: Mapped[str] = mapped_column(String(16), default="medium")
    status: Mapped[str] = mapped_column(String(16), default=RuleStatus.EXPERIMENTAL)
    scope: Mapped[str] = mapped_column(String(200))  # finding:<id>, case:<id>, iocs:<hash>, ...
    origin: Mapped[str] = mapped_column(String(64), default="api")  # api, detection.auto-rules
    techniques: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid()), default=list)
    entity_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid()), default=list)
    fingerprint: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DetectionCoverage(TenantMixin, Base):
    """A detection the tenant already has, for one ATT&CK technique."""

    __tablename__ = "detection_coverage"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "technique_id", "source", "rule_name", name="uq_detection_coverage_entry"
        ),
        CheckConstraint(
            "technique_id ~ '^T[0-9]{4}([.][0-9]{3})?$'", name="ck_detection_coverage_technique"
        ),
        Index("ix_detection_coverage_tenant_technique", "tenant_id", "technique_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    technique_id: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(64), default="manual")  # e.g. sentinel, sigma-upload
    rule_name: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())

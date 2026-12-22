"""Pipeline input and output contracts.

Collectors (every module) emit ``RawEvent`` objects. The pipeline turns them into
graph entities, relationships and, when an event matters to the tenant, a ``Finding``.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from koopa.core.models.enums import EntityType, Module


class ObservableIn(BaseModel):
    type: EntityType
    value: str = Field(min_length=1, max_length=4096)
    attributes: dict[str, Any] = Field(default_factory=dict)


class RelationIn(BaseModel):
    """An edge between two observables of the same event, by index."""

    source: int = Field(ge=0)
    target: int = Field(ge=0)
    type: str = Field(default="related-to", max_length=48)
    weight: float = Field(default=0.5, ge=0, le=1)


class RawEvent(BaseModel):
    source: str = Field(min_length=1, max_length=64, description="collector name")
    module: Module
    category: str = Field(min_length=1, max_length=64, description="e.g. lookalike-domain")
    observables: list[ObservableIn] = Field(min_length=1, max_length=200)
    relations: list[RelationIn] = Field(default_factory=list)
    title: str | None = Field(default=None, max_length=500)
    description: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    signals: dict[str, Any] = Field(
        default_factory=dict, description="risk signals, see koopa.core.risk.engine"
    )
    confidence: float = Field(default=0.8, ge=0, le=1)
    asset_id: uuid.UUID | None = Field(
        default=None, description="set when the collector already knows the affected asset"
    )
    require_match: bool = Field(
        default=True, description="drop the event unless it matches a tenant asset"
    )
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_url: str | None = Field(
        default=None, max_length=2000, description="page or record the collector read this from"
    )

    @field_validator("observed_at")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=UTC)


class ProcessResult(BaseModel):
    accepted: bool
    reason: str | None = None
    finding_id: uuid.UUID | None = None
    created: bool = False
    risk_score: int | None = None
    severity: str | None = None
    entity_ids: list[uuid.UUID] = Field(default_factory=list)
    # Alert outbox hint: set when a finding is created, severity rises, or is reopened.
    # Callers must publish to the findings stream *after* the DB transaction commits.
    change_kind: str | None = None

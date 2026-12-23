"""Request / response models of the public API."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from koopa.core.models.enums import AssetType, CaseStatus, FindingStatus, Severity


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AssetIn(BaseModel):
    type: AssetType
    value: str = Field(min_length=1, max_length=512)
    attributes: dict[str, Any] = Field(default_factory=dict)
    criticality: int = Field(default=3, ge=1, le=5)


class AssetPatch(BaseModel):
    value: str | None = Field(default=None, min_length=1, max_length=512)
    attributes: dict[str, Any] | None = None  # replaces the asset's attributes
    criticality: int | None = Field(default=None, ge=1, le=5)


class AssetOut(ORM):
    id: uuid.UUID
    type: str
    value: str
    attributes: dict[str, Any]
    criticality: int
    created_at: datetime


class EntityOut(ORM):
    id: uuid.UUID
    type: str
    value: str
    attributes: dict[str, Any]
    sources: dict[str, Any]
    sightings: int
    first_seen: datetime
    last_seen: datetime


class FindingOut(ORM):
    id: uuid.UUID
    module: str
    category: str
    title: str
    description: str
    severity: str
    risk_score: int
    confidence: float
    status: str
    tlp: str | None = None
    asset_id: uuid.UUID | None
    primary_entity_id: uuid.UUID | None
    case_id: uuid.UUID | None
    match: dict[str, Any]
    risk_factors: dict[str, Any]
    occurrences: int
    first_seen: datetime
    last_seen: datetime


class FindingDetail(FindingOut):
    evidence: dict[str, Any]
    entities: list[EntityOut] = Field(default_factory=list)


class FindingUpdate(BaseModel):
    status: FindingStatus | None = None
    case_id: uuid.UUID | None = None
    tlp: str | None = None


class CaseIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    severity: Severity = Severity.MEDIUM
    assignee: str | None = None
    finding_ids: list[uuid.UUID] = Field(default_factory=list)


class CaseUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    status: CaseStatus | None = None
    severity: Severity | None = None
    assignee: str | None = None


class CaseOut(ORM):
    id: uuid.UUID
    title: str
    description: str
    status: str
    severity: str
    assignee: str | None
    created_at: datetime
    updated_at: datetime


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class EnqueueResult(BaseModel):
    queued: int
    ids: list[str]

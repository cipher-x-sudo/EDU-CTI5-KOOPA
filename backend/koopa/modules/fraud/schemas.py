"""Request / response models of the fraud API."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from koopa.modules.fraud.models import MAX_TEXT, Channel


class ReportIn(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT, description="message or complaint text")
    channel: Channel = Channel.OTHER
    number: str | None = Field(
        default=None, max_length=64, description="caller ID / sender number, if known"
    )
    reporter: str | None = Field(
        default=None, max_length=200, description="victim identifier; stored only as a keyed hash"
    )
    reported_at: datetime | None = None
    external_id: str | None = Field(default=None, max_length=128)


class ReportResult(BaseModel):
    report_id: uuid.UUID | None
    duplicate: bool
    scam_label: str | None
    scam_score: float
    language: str
    numbers: list[str]
    matched_asset_id: uuid.UUID | None
    events: int
    report_counts: dict[str, int]
    findings: list[dict[str, Any]] = Field(default_factory=list)


class SubmitResult(BaseModel):
    mode: str  # sync | async
    stored: int
    duplicates: int
    events: int
    queued: int = 0
    results: list[ReportResult]


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    channel: str
    source: str
    external_id: str | None
    reporter_hash: str | None
    raw_text: str
    language: str
    entities: dict[str, Any]
    numbers: list[str]
    scam_label: str | None
    scam_score: float
    matched_asset_id: uuid.UUID | None
    reported_at: datetime
    created_at: datetime


class ReportPage(BaseModel):
    items: list[ReportOut]
    total: int
    limit: int
    offset: int


class NumberStat(BaseModel):
    number: str
    reports: int
    first_seen: datetime
    last_seen: datetime
    labels: list[str]
    channels: list[str]
    impersonated_asset_ids: list[uuid.UUID]


class NumberPage(BaseModel):
    items: list[NumberStat]
    total: int
    limit: int
    offset: int


class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    number: str | None = Field(default=None, max_length=64)

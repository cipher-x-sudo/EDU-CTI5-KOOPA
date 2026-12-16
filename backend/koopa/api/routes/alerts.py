"""Core API: alert channels, rules and delivery history."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.alerts.channels import channel_public_config, pack_secrets
from koopa.alerts.models import AlertChannel, AlertDelivery, AlertRule
from koopa.alerts.service import send_test
from koopa.alerts.ssrf import UnsafeURL
from koopa.api.deps import get_session, require
from koopa.api.schemas import ORM, Page
from koopa.core.models.enums import Role, Severity
from koopa.security import Principal

router = APIRouter(prefix="/v1/alerts", tags=["alerts"])


class ChannelIn(BaseModel):
    type: str = Field(pattern="^(webhook|slack|email)$")
    name: str = Field(min_length=1, max_length=200)
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)


class ChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secrets: dict[str, str] | None = None


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    enabled: bool = True
    min_severity: str = Field(default="high")
    modules: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    change_kinds: list[str] = Field(default_factory=lambda: ["created", "escalated", "reopened"])
    channel_ids: list[uuid.UUID] = Field(default_factory=list)


class RuleUpdate(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    min_severity: str | None = None
    modules: list[str] | None = None
    categories: list[str] | None = None
    change_kinds: list[str] | None = None
    channel_ids: list[uuid.UUID] | None = None


class RuleOut(ORM):
    id: uuid.UUID
    name: str
    enabled: bool
    min_severity: str
    modules: list[str]
    categories: list[str]
    change_kinds: list[str]
    channel_ids: list[uuid.UUID]
    created_at: datetime
    updated_at: datetime


class DeliveryOut(ORM):
    id: uuid.UUID
    finding_id: uuid.UUID | None
    channel_id: uuid.UUID
    kind: str
    dedupe: str
    status: str
    attempts: int
    last_error: str | None
    payload_summary: str
    sent_at: datetime | None
    next_attempt_at: datetime | None
    created_at: datetime


def _severity_ok(value: str) -> str:
    try:
        return Severity(value).value
    except ValueError as exc:
        raise HTTPException(422, f"invalid severity: {value}") from exc


def _kinds_ok(kinds: list[str]) -> list[str]:
    allowed = {"created", "escalated", "reopened", "takedown_overdue", "takedown_follow_up"}
    bad = [k for k in kinds if k not in allowed]
    if bad:
        raise HTTPException(422, f"invalid change_kinds: {bad}")
    return kinds


# --- channels ---------------------------------------------------------------------------


@router.get("/channels")
async def list_channels(
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    rows = (await session.execute(select(AlertChannel).order_by(AlertChannel.created_at))).scalars()
    return [channel_public_config(c) for c in rows]


@router.post("/channels", status_code=status.HTTP_201_CREATED)
async def create_channel(
    body: ChannelIn,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        cfg, secrets = pack_secrets(body.type, body.secrets, body.config)
    except (UnsafeURL, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    row = AlertChannel(
        tenant_id=principal.tenant_id,
        type=body.type,
        name=body.name,
        enabled=body.enabled,
        config=cfg,
        secrets=secrets,
    )
    session.add(row)
    await session.flush()
    return channel_public_config(row)


@router.put("/channels/{channel_id}")
async def update_channel(
    channel_id: uuid.UUID,
    body: ChannelUpdate,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    row = await session.get(AlertChannel, channel_id)
    if row is None:
        raise HTTPException(404, "channel not found")
    if body.name is not None:
        row.name = body.name
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.config is not None or body.secrets is not None:
        try:
            cfg, secrets = pack_secrets(
                row.type,
                body.secrets if body.secrets is not None else {},
                body.config if body.config is not None else dict(row.config or {}),
            )
        except (UnsafeURL, ValueError) as exc:
            raise HTTPException(422, str(exc)) from exc
        if body.config is not None:
            row.config = cfg
        if body.secrets:
            merged = dict(row.secrets or {})
            merged.update(secrets)
            row.secrets = merged
        elif body.config is not None and secrets:
            row.secrets = {**(row.secrets or {}), **secrets}
    await session.flush()
    return channel_public_config(row)


@router.delete("/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_channel(
    channel_id: uuid.UUID,
    _: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> None:
    row = await session.get(AlertChannel, channel_id)
    if row is None:
        raise HTTPException(404, "channel not found")
    await session.delete(row)


@router.post("/channels/{channel_id}/test")
async def test_channel(
    channel_id: uuid.UUID,
    principal: Principal = Depends(require(Role.ADMIN)),
) -> dict:
    try:
        row = await send_test(principal.tenant_id, channel_id)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    return {
        "id": str(row.id),
        "status": row.status,
        "attempts": row.attempts,
        "last_error": row.last_error,
        "sent_at": row.sent_at,
    }


# --- rules ------------------------------------------------------------------------------


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> list[AlertRule]:
    return list((await session.execute(select(AlertRule).order_by(AlertRule.created_at))).scalars())


@router.post("/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(
    body: RuleIn,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> AlertRule:
    row = AlertRule(
        tenant_id=principal.tenant_id,
        name=body.name,
        enabled=body.enabled,
        min_severity=_severity_ok(body.min_severity),
        modules=body.modules,
        categories=body.categories,
        change_kinds=_kinds_ok(body.change_kinds),
        channel_ids=body.channel_ids,
    )
    session.add(row)
    await session.flush()
    return row


@router.put("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: uuid.UUID,
    body: RuleUpdate,
    _: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> AlertRule:
    row = await session.get(AlertRule, rule_id)
    if row is None:
        raise HTTPException(404, "rule not found")
    if body.name is not None:
        row.name = body.name
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.min_severity is not None:
        row.min_severity = _severity_ok(body.min_severity)
    if body.modules is not None:
        row.modules = body.modules
    if body.categories is not None:
        row.categories = body.categories
    if body.change_kinds is not None:
        row.change_kinds = _kinds_ok(body.change_kinds)
    if body.channel_ids is not None:
        row.channel_ids = body.channel_ids
    await session.flush()
    return row


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: uuid.UUID,
    _: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> None:
    row = await session.get(AlertRule, rule_id)
    if row is None:
        raise HTTPException(404, "rule not found")
    await session.delete(row)


# --- deliveries -------------------------------------------------------------------------


@router.get("/deliveries", response_model=Page[DeliveryOut])
async def list_deliveries(
    status_filter: str | None = Query(None, alias="status"),
    channel_id: uuid.UUID | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    q = select(AlertDelivery)
    if status_filter:
        q = q.where(AlertDelivery.status == status_filter)
    if channel_id:
        q = q.where(AlertDelivery.channel_id == channel_id)
    total = await session.scalar(select(func.count()).select_from(q.subquery()))
    rows = (
        (
            await session.execute(
                q.order_by(AlertDelivery.created_at.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return {"items": rows, "total": total or 0, "limit": limit, "offset": offset}

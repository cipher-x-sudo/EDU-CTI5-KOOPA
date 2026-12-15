"""Core API: list / configure / run collectors and view recent runs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import ORM, Page
from koopa.collectors import registry
from koopa.core.models import CollectorRun, CollectorSchedule
from koopa.core.models.enums import Role
from koopa.modules import discover
from koopa.scheduler.cron import validate_cron
from koopa.scheduler.service import compute_next_run, ensure_schedules
from koopa.security import Principal

router = APIRouter(prefix="/v1/collectors", tags=["collectors"])


class CollectorOut(BaseModel):
    name: str
    module: str
    default_schedule: str | None
    streaming: bool
    enabled: bool
    cron: str | None
    effective_cron: str | None
    config: dict[str, Any]
    run_requested: bool
    last_run_at: datetime | None
    last_status: str | None
    last_error: str | None
    last_event_count: int | None
    next_run_at: datetime | None


class CollectorUpdate(BaseModel):
    enabled: bool | None = None
    cron: str | None = Field(
        default=None, description="Override cron; empty string clears to default"
    )
    config: dict[str, Any] | None = None
    clear_cron: bool = False


class CollectorRunOut(ORM):
    id: uuid.UUID
    collector_name: str
    trigger: str
    status: str
    event_count: int | None
    error: str | None
    started_at: datetime
    finished_at: datetime | None


class RunQueued(BaseModel):
    name: str
    queued: bool = True


def _known(name: str) -> type:
    discover()
    cls = registry().get(name)
    if cls is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown collector: {name}")
    return cls


def _to_out(cls: type, row: CollectorSchedule) -> CollectorOut:
    default = cls.schedule
    override = row.cron
    try:
        eff = override if override else default
        if eff:
            validate_cron(eff)
    except ValueError:
        eff = override or default
    return CollectorOut(
        name=cls.name,
        module=cls.module.value if hasattr(cls.module, "value") else str(cls.module),
        default_schedule=default,
        streaming=default is None,
        enabled=row.enabled,
        cron=row.cron,
        effective_cron=eff,
        config=dict(row.config or {}),
        run_requested=row.run_requested,
        last_run_at=row.last_run_at,
        last_status=row.last_status,
        last_error=row.last_error,
        last_event_count=row.last_event_count,
        next_run_at=row.next_run_at,
    )


@router.get("", response_model=list[CollectorOut])
async def list_collectors(
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> list[CollectorOut]:
    discover()
    rows = {r.collector_name: r for r in await ensure_schedules(session, principal.tenant_id)}
    out: list[CollectorOut] = []
    for name, cls in sorted(registry().items()):
        row = rows.get(name)
        if row is None:
            continue
        out.append(_to_out(cls, row))
    return out


@router.put("/{name}", response_model=CollectorOut)
async def update_collector(
    name: str,
    body: CollectorUpdate,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> CollectorOut:
    cls = _known(name)
    await ensure_schedules(session, principal.tenant_id)
    row = (
        await session.execute(
            select(CollectorSchedule).where(CollectorSchedule.collector_name == name)
        )
    ).scalar_one()
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.clear_cron:
        row.cron = None
    elif body.cron is not None:
        if body.cron.strip() == "":
            row.cron = None
        else:
            try:
                row.cron = validate_cron(body.cron)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc
    if body.config is not None:
        row.config = body.config
    row.next_run_at = compute_next_run(name, row.cron, datetime.now(UTC))
    await session.flush()
    return _to_out(cls, row)


@router.post("/{name}/run", response_model=RunQueued)
async def run_collector_now(
    name: str,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> RunQueued:
    _known(name)
    await ensure_schedules(session, principal.tenant_id)
    row = (
        await session.execute(
            select(CollectorSchedule).where(CollectorSchedule.collector_name == name)
        )
    ).scalar_one()
    row.run_requested = True
    row.next_run_at = datetime.now(UTC)
    await session.flush()
    return RunQueued(name=name)


@router.get("/{name}/runs", response_model=Page[CollectorRunOut])
async def list_runs(
    name: str,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> dict:
    _known(name)
    q = (
        select(CollectorRun)
        .where(CollectorRun.collector_name == name)
        .order_by(CollectorRun.started_at.desc())
    )
    total_q = select(CollectorRun).where(CollectorRun.collector_name == name)
    from sqlalchemy import func

    total = await session.scalar(select(func.count()).select_from(total_q.subquery()))
    rows = (await session.execute(q.limit(limit).offset(offset))).scalars().all()
    return {"items": rows, "total": total or 0, "limit": limit, "offset": offset}

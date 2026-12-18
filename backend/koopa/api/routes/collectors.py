"""Core API: list / configure / run collectors and view recent runs."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.api.deps import get_session, require
from koopa.api.schemas import ORM, Page
from koopa.collectors import registry
from koopa.collectors.readiness import collector_need
from koopa.core.models import CollectorRun, CollectorSchedule
from koopa.core.models.enums import Role
from koopa.modules import discover
from koopa.scheduler.cron import validate_cron
from koopa.scheduler.service import (
    compute_next_run,
    ensure_schedules,
    publish_scheduler_wake,
    tenant_assets_snapshot,
)
from koopa.security import Principal

log = logging.getLogger("koopa.api.collectors")

router = APIRouter(prefix="/v1/collectors", tags=["collectors"])


async def _wake_after_commit(session: AsyncSession) -> None:
    """Commit the request transaction, then notify the scheduler (best-effort)."""
    await session.commit()
    try:
        await publish_scheduler_wake()
    except Exception:
        log.warning(
            "scheduler wake publish failed; next tick will pick up run_requested", exc_info=True
        )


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
    ready: bool
    need: str | None = None
    last_duration_seconds: float | None = None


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


def _duration_seconds(run: CollectorRun | None) -> float | None:
    if run is None or run.finished_at is None:
        return None
    return (run.finished_at - run.started_at).total_seconds()


def _to_out(
    cls: type,
    row: CollectorSchedule,
    *,
    need: str | None,
    last_duration_seconds: float | None,
) -> CollectorOut:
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
        ready=need is None,
        need=need,
        last_duration_seconds=last_duration_seconds,
    )


async def _latest_run_durations(session: AsyncSession) -> dict[str, float | None]:
    subq = (
        select(
            CollectorRun.collector_name,
            func.max(CollectorRun.started_at).label("max_started"),
        ).group_by(CollectorRun.collector_name)
    ).subquery()
    rows = (
        (
            await session.execute(
                select(CollectorRun).join(
                    subq,
                    (CollectorRun.collector_name == subq.c.collector_name)
                    & (CollectorRun.started_at == subq.c.max_started),
                )
            )
        )
        .scalars()
        .all()
    )
    return {r.collector_name: _duration_seconds(r) for r in rows}


@router.get("", response_model=list[CollectorOut])
async def list_collectors(
    principal: Principal = Depends(require(Role.VIEWER)),
    session: AsyncSession = Depends(get_session),
) -> list[CollectorOut]:
    discover()
    assets = await tenant_assets_snapshot(session)
    rows = {r.collector_name: r for r in await ensure_schedules(session, principal.tenant_id)}
    durations = await _latest_run_durations(session)
    out: list[CollectorOut] = []
    for name, cls in registry().items():
        row = rows.get(name)
        if row is None:
            continue
        cfg = dict(row.config or {})
        need_obj = collector_need(name, config=cfg, assets=assets)
        need_msg = need_obj.message if need_obj else None
        out.append(
            _to_out(
                cls,
                row,
                need=need_msg,
                last_duration_seconds=durations.get(name),
            )
        )
    out.sort(key=lambda c: (0 if c.ready else 1, c.module, c.name))
    return out


@router.put("/{name}", response_model=CollectorOut)
async def update_collector(
    name: str,
    body: CollectorUpdate,
    principal: Principal = Depends(require(Role.ADMIN)),
    session: AsyncSession = Depends(get_session),
) -> CollectorOut:
    cls = _known(name)
    assets = await tenant_assets_snapshot(session)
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
    cfg = dict(row.config or {})
    need_obj = collector_need(name, config=cfg, assets=assets)
    return _to_out(
        cls,
        row,
        need=need_obj.message if need_obj else None,
        last_duration_seconds=None,
    )


@router.post("/run-all", response_model=list[RunQueued])
async def run_all_collectors(
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> list[RunQueued]:
    discover()
    assets = await tenant_assets_snapshot(session)
    rows = {r.collector_name: r for r in await ensure_schedules(session, principal.tenant_id)}
    now = datetime.now(UTC)
    queued: list[RunQueued] = []
    for name in registry():
        row = rows.get(name)
        if row is None or not row.enabled:
            continue
        need_obj = collector_need(name, config=dict(row.config or {}), assets=assets)
        if need_obj is not None:
            continue
        row.run_requested = True
        row.next_run_at = now
        queued.append(RunQueued(name=name))
    if queued:
        await session.flush()
        await _wake_after_commit(session)
    return queued


@router.post("/{name}/run", response_model=RunQueued)
async def run_collector_now(
    name: str,
    principal: Principal = Depends(require(Role.ANALYST)),
    session: AsyncSession = Depends(get_session),
) -> RunQueued:
    _known(name)
    assets = await tenant_assets_snapshot(session)
    await ensure_schedules(session, principal.tenant_id)
    row = (
        await session.execute(
            select(CollectorSchedule).where(CollectorSchedule.collector_name == name)
        )
    ).scalar_one()
    need_obj = collector_need(name, config=dict(row.config or {}), assets=assets)
    if need_obj is not None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, need_obj.message)
    row.run_requested = True
    row.next_run_at = datetime.now(UTC)
    await session.flush()
    await _wake_after_commit(session)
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

    total = await session.scalar(select(func.count()).select_from(total_q.subquery()))
    rows = (await session.execute(q.limit(limit).offset(offset))).scalars().all()
    return {"items": rows, "total": total or 0, "limit": limit, "offset": offset}

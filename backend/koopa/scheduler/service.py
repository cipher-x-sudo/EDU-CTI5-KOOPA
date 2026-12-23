"""Ensure schedules, select due jobs, run collectors under a Redis lock."""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from koopa.bus import get_redis
from koopa.collectors import NotConfigured, registry
from koopa.collectors.readiness import (
    OPTIONAL_UNTIL_READY,
    default_enabled_for_new,
    should_auto_enable,
)
from koopa.collectors.runner import run_collector
from koopa.config import get_settings
from koopa.core.models import Asset, CollectorRun, CollectorSchedule, Tenant
from koopa.db import admin_session, tenant_session
from koopa.modules import discover
from koopa.scheduler.cron import next_run_at, validate_cron

log = logging.getLogger("koopa.scheduler")

SCHEDULER_WAKE_CHANNEL = "koopa:scheduler:wake"

RUN_HISTORY_KEEP = 100
ABANDONED_MSG = "abandoned (scheduler restarted or crashed)"


@dataclass
class DueJob:
    tenant_id: uuid.UUID
    collector_name: str
    cron: str | None
    config: dict[str, Any] = field(default_factory=dict)
    run_requested: bool = False


def effective_cron(collector_name: str, override: str | None) -> str | None:
    """Cron used for scheduling: row override, else collector ClassVar, else None (streaming)."""
    if override is not None and override.strip() != "":
        return validate_cron(override)
    cls = registry().get(collector_name)
    if cls is None:
        return None
    sched = cls.schedule
    if sched is None:
        return None
    return validate_cron(sched)


def compute_next_run(
    collector_name: str, override: str | None, after: datetime | None = None
) -> datetime | None:
    cron = effective_cron(collector_name, override)
    if cron is None:
        return None
    return next_run_at(cron, after)


async def publish_scheduler_wake() -> None:
    await get_redis().publish(SCHEDULER_WAKE_CHANNEL, "1")


async def tenant_assets_snapshot(session: AsyncSession) -> list[dict[str, Any]]:
    assets = (await session.execute(select(Asset))).scalars().all()
    return [
        {
            "id": str(a.id),
            "type": a.type,
            "value": a.value,
            "attributes": a.attributes or {},
            "criticality": a.criticality,
        }
        for a in assets
    ]


async def ensure_schedules(session: AsyncSession, tenant_id: uuid.UUID) -> list[CollectorSchedule]:
    """Create missing schedule rows; optional collectors respect readiness."""
    discover()
    assets = await tenant_assets_snapshot(session)
    existing = {
        row.collector_name: row
        for row in (await session.execute(select(CollectorSchedule))).scalars()
    }
    now = datetime.now(UTC)
    created: list[CollectorSchedule] = []
    for name, cls in registry().items():
        if name in existing:
            row = existing[name]
            if name in OPTIONAL_UNTIL_READY:
                cfg = dict(row.config or {})
                if not row.enabled and should_auto_enable(name, config=cfg, assets=assets):
                    row.enabled = True
            # Collector gained a default cron (e.g. CT moved from streaming → poll): schedule it.
            if row.next_run_at is None and row.cron is None and cls.schedule and row.enabled:
                row.next_run_at = compute_next_run(name, None, now)
            continue
        cron_default = cls.schedule
        cfg: dict[str, Any] = {}
        row = CollectorSchedule(
            tenant_id=tenant_id,
            collector_name=name,
            enabled=default_enabled_for_new(name, config=cfg, assets=assets),
            cron=None,
            config=cfg,
            run_requested=False,
            next_run_at=compute_next_run(name, None, now) if cron_default else None,
        )
        session.add(row)
        created.append(row)
        existing[name] = row
    if created:
        await session.flush()
    return list(existing.values())


async def seed_tenant_schedules(tenant_id: uuid.UUID) -> None:
    async with tenant_session(tenant_id) as session:
        await ensure_schedules(session, tenant_id)


async def list_due_for_tenant(
    session: AsyncSession, now: datetime | None = None
) -> list[CollectorSchedule]:
    """Schedules due for this tenant: enabled+next_run_at, or run_requested."""
    now = now or datetime.now(UTC)
    rows = (await session.execute(select(CollectorSchedule))).scalars().all()
    due: list[CollectorSchedule] = []
    for row in rows:
        if row.run_requested:
            due.append(row)
            continue
        if not row.enabled:
            continue
        if row.next_run_at is None:
            continue
        if row.next_run_at <= now:
            due.append(row)
    return due


async def find_due_jobs(now: datetime | None = None) -> list[DueJob]:
    """Across all tenants (admin lists tenants; each schedule read under RLS)."""
    now = now or datetime.now(UTC)
    async with admin_session() as s:
        tenants = (await s.execute(select(Tenant.id))).scalars().all()
    out: list[DueJob] = []
    for tid in tenants:
        async with tenant_session(tid) as session:
            await ensure_schedules(session, tid)
            for row in await list_due_for_tenant(session, now):
                out.append(
                    DueJob(
                        tenant_id=tid,
                        collector_name=row.collector_name,
                        cron=row.cron,
                        config=dict(row.config or {}),
                        run_requested=row.run_requested,
                    )
                )
    return out


def lock_key(tenant_id: uuid.UUID, collector_name: str) -> str:
    return f"koopa:scheduler:lock:{tenant_id}:{collector_name}"


async def try_lock(tenant_id: uuid.UUID, collector_name: str, ttl: int) -> bool:
    redis = get_redis()
    return bool(await redis.set(lock_key(tenant_id, collector_name), "1", nx=True, ex=ttl))


async def release_lock(tenant_id: uuid.UUID, collector_name: str) -> None:
    await get_redis().delete(lock_key(tenant_id, collector_name))


def lock_ttl_seconds(timeout: float) -> int:
    """TTL must outlive wait_for so thread-backed collectors cannot overlap after timeout."""
    return max(int(timeout * 2), int(timeout) + 30, 60)


async def abandon_stale_runs(now: datetime | None = None) -> int:
    """Mark runs left ``running`` past timeout+grace as abandoned; fix schedule last_status."""
    settings = get_settings()
    now = now or datetime.now(UTC)
    grace = timedelta(seconds=settings.scheduler_run_timeout + 60)
    cutoff = now - grace
    fixed = 0
    async with admin_session() as s:
        tenants = (await s.execute(select(Tenant.id))).scalars().all()
    for tid in tenants:
        async with tenant_session(tid) as session:
            stale = (
                (
                    await session.execute(
                        select(CollectorRun).where(
                            CollectorRun.status == "running",
                            CollectorRun.started_at < cutoff,
                        )
                    )
                )
                .scalars()
                .all()
            )
            names: set[str] = set()
            for run in stale:
                run.status = "error"
                run.error = ABANDONED_MSG
                run.finished_at = now
                run.event_count = run.event_count or 0
                names.add(run.collector_name)
                fixed += 1
            if names:
                await session.execute(
                    update(CollectorSchedule)
                    .where(
                        CollectorSchedule.collector_name.in_(names),
                        CollectorSchedule.last_status == "running",
                    )
                    .values(last_status="error", last_error=ABANDONED_MSG)
                )
    if fixed:
        log.warning("abandoned %d stale collector run(s)", fixed)
    return fixed


async def _prune_runs(session: AsyncSession, collector_name: str) -> None:
    rows = (
        (
            await session.execute(
                select(CollectorRun)
                .where(CollectorRun.collector_name == collector_name)
                .order_by(CollectorRun.started_at.desc())
                .offset(RUN_HISTORY_KEEP)
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        await session.delete(row)


async def execute_run(
    tenant_id: uuid.UUID,
    collector_name: str,
    *,
    config: dict[str, Any] | None = None,
    cron_override: str | None = None,
    trigger: str = "scheduled",
    timeout: float | None = None,
) -> CollectorRun:
    """Run one collector under lock; record schedule + run history. Never raises to caller."""
    settings = get_settings()
    timeout = settings.scheduler_run_timeout if timeout is None else timeout
    lock_ttl = lock_ttl_seconds(timeout)

    if not await try_lock(tenant_id, collector_name, lock_ttl):
        log.info("skip %s for %s: lock held", collector_name, tenant_id)
        return CollectorRun(
            tenant_id=tenant_id,
            collector_name=collector_name,
            trigger=trigger,
            status="error",
            error="lock not acquired (already running)",
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            event_count=0,
        )

    started = datetime.now(UTC)
    run_id = uuid.uuid4()
    async with tenant_session(tenant_id) as session:
        session.add(
            CollectorRun(
                id=run_id,
                tenant_id=tenant_id,
                collector_name=collector_name,
                trigger=trigger,
                status="running",
                started_at=started,
            )
        )
        row = (
            await session.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == collector_name)
            )
        ).scalar_one_or_none()
        if row is None:
            await ensure_schedules(session, tenant_id)
            row = (
                await session.execute(
                    select(CollectorSchedule).where(
                        CollectorSchedule.collector_name == collector_name
                    )
                )
            ).scalar_one()
        row.last_status = "running"
        row.last_error = None
        # Consume the request now: one made while this run works (a new finding to review)
        # stays set and starts the collector again right after.
        row.run_requested = False
        cfg = config if config is not None else dict(row.config or {})
        cron_override = cron_override if cron_override is not None else row.cron

    status = "ok"
    error: str | None = None
    count = 0
    timed_out = False
    try:
        count = await asyncio.wait_for(
            run_collector(collector_name, tenant_id, cfg),
            timeout=timeout,
        )
    except TimeoutError:
        status = "timeout"
        timed_out = True
        error = f"timed out after {timeout}s"
        log.warning("%s for %s timed out (lock held until TTL)", collector_name, tenant_id)
    except NotConfigured as exc:
        status = "skipped"
        error = str(exc)[:2000]
        log.info("%s for %s skipped: %s", collector_name, tenant_id, error)
    except Exception as exc:
        status = "error"
        error = str(exc)[:2000]
        log.exception("collector %s failed for %s", collector_name, tenant_id)
    finally:
        # On timeout, thread-backed work may still run; keep the lock until Redis TTL.
        if not timed_out:
            await release_lock(tenant_id, collector_name)

    finished = datetime.now(UTC)
    async with tenant_session(tenant_id) as session:
        run = await session.get(CollectorRun, run_id)
        if run is None:
            run = CollectorRun(
                id=run_id,
                tenant_id=tenant_id,
                collector_name=collector_name,
                trigger=trigger,
                started_at=started,
            )
            session.add(run)
        run.status = status
        if status == "ok":
            sched_status = "ok"
        elif status == "skipped":
            sched_status = "skipped"
        else:
            sched_status = "error"  # timeout/error → schedule last_status
        run.event_count = count
        run.error = error
        run.finished_at = finished

        row = (
            await session.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == collector_name)
            )
        ).scalar_one_or_none()
        if row is not None:
            row.last_run_at = finished
            row.last_status = sched_status
            row.last_error = error
            row.last_event_count = count
            row.next_run_at = compute_next_run(collector_name, row.cron, finished)
        await _prune_runs(session, collector_name)
        await session.flush()
        return run

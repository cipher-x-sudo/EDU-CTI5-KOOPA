"""Collector scheduler: due-job loop as a separate process from the pipeline worker."""

from __future__ import annotations

import asyncio
import logging

from koopa.config import get_settings
from koopa.modules import discover
from koopa.scheduler.service import abandon_stale_runs, execute_run, find_due_jobs

log = logging.getLogger("koopa.scheduler")


async def tick() -> None:
    """Find due schedules and run each with bounded concurrency; failures stay isolated."""
    await abandon_stale_runs()
    try:
        from koopa.takedowns.jobs import tick_takedowns

        counts = await tick_takedowns()
        if any(counts.values()):
            log.info("takedown jobs: %s", counts)
    except Exception:
        log.exception("takedown jobs failed")

    jobs = await find_due_jobs()
    if not jobs:
        return
    settings = get_settings()
    limit = max(1, settings.scheduler_concurrency)
    sem = asyncio.Semaphore(limit)
    log.info("due jobs: %d (concurrency=%d)", len(jobs), limit)

    async def _one(job) -> None:
        trigger = "manual" if job.run_requested else "scheduled"
        async with sem:
            try:
                await execute_run(
                    job.tenant_id,
                    job.collector_name,
                    config=dict(job.config or {}),
                    cron_override=job.cron,
                    trigger=trigger,
                )
            except Exception:
                log.exception(
                    "unexpected failure running %s for tenant %s",
                    job.collector_name,
                    job.tenant_id,
                )

    await asyncio.gather(*(_one(job) for job in jobs))


async def run(stop: asyncio.Event | None = None) -> None:
    settings = get_settings()
    discover()
    if not settings.scheduler_enabled:
        log.warning("KOOPA_SCHEDULER_ENABLED=false — scheduler idle (no jobs will run)")
        while stop is None or not stop.is_set():
            await asyncio.sleep(settings.scheduler_interval_seconds)
            if stop and stop.is_set():
                return
        return

    log.info(
        "scheduler started (interval=%ss timeout=%ss concurrency=%s)",
        settings.scheduler_interval_seconds,
        settings.scheduler_run_timeout,
        settings.scheduler_concurrency,
    )
    await abandon_stale_runs()
    while stop is None or not stop.is_set():
        try:
            await tick()
        except Exception:
            log.exception("scheduler tick failed")
        if stop is not None:
            try:
                await asyncio.wait_for(stop.wait(), timeout=settings.scheduler_interval_seconds)
                return
            except TimeoutError:
                continue
        else:
            await asyncio.sleep(settings.scheduler_interval_seconds)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run())

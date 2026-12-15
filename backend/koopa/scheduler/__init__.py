"""Collector scheduler: due-job loop as a separate process from the pipeline worker."""

from __future__ import annotations

import asyncio
import logging

from koopa.config import get_settings
from koopa.modules import discover
from koopa.scheduler.service import execute_run, find_due_jobs

log = logging.getLogger("koopa.scheduler")


async def tick() -> None:
    """Find due schedules and run each; one failure must not stop the others."""
    jobs = await find_due_jobs()
    if not jobs:
        return
    log.info("due jobs: %d", len(jobs))
    for job in jobs:
        trigger = "manual" if job.run_requested else "scheduled"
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
        "scheduler started (interval=%ss timeout=%ss)",
        settings.scheduler_interval_seconds,
        settings.scheduler_run_timeout,
    )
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

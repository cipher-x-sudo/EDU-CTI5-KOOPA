"""Collector scheduler: due-job loop as a separate process from the pipeline worker."""

from __future__ import annotations

import asyncio
import contextlib
import logging

from koopa.bus import get_redis
from koopa.config import get_settings
from koopa.modules import discover
from koopa.scheduler.service import (
    SCHEDULER_WAKE_CHANNEL,
    abandon_stale_runs,
    execute_run,
    find_due_jobs,
)

log = logging.getLogger("koopa.scheduler")

# Jobs started by earlier ticks and still running (the loop does not wait for them).
_inflight: dict[tuple[object, str], asyncio.Task] = {}
_shared_sem: asyncio.Semaphore | None = None


async def tick(wait: bool = True) -> None:
    """Find due schedules and run each with bounded concurrency; failures stay isolated.

    ``wait=False`` (the scheduler loop) starts the jobs and returns, so one slow collector
    does not hold up the rest: a finding's AI review starts within a tick, not after the
    slowest job of the batch. A job still running from an earlier tick is not started again.
    """
    global _shared_sem
    await abandon_stale_runs()
    for key in [k for k, t in _inflight.items() if t.done()]:
        del _inflight[key]
    jobs = [j for j in await find_due_jobs() if (j.tenant_id, j.collector_name) not in _inflight]
    if not jobs:
        return
    settings = get_settings()
    limit = max(1, settings.scheduler_concurrency)
    if wait:
        sem = asyncio.Semaphore(limit)
    else:
        _shared_sem = _shared_sem or asyncio.Semaphore(limit)
        sem = _shared_sem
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

    tasks = []
    for job in jobs:
        task = asyncio.create_task(_one(job), name=f"collector:{job.collector_name}")
        _inflight[(job.tenant_id, job.collector_name)] = task
        tasks.append(task)
    if wait:
        await asyncio.gather(*tasks)


async def _sleep_interval_or_stop(interval: float, stop: asyncio.Event | None) -> bool:
    """Wait for ``interval`` or ``stop``. Returns True when the loop should exit."""
    if stop is None:
        await asyncio.sleep(interval)
        return False
    try:
        await asyncio.wait_for(stop.wait(), timeout=interval)
        return True
    except TimeoutError:
        return False


async def _wait_interval_or_wake(interval: float, stop: asyncio.Event | None) -> bool:
    """Block up to ``interval`` seconds or until a scheduler wake message. Returns True to exit."""
    try:
        redis = get_redis()
        pubsub = redis.pubsub()
        await pubsub.subscribe(SCHEDULER_WAKE_CHANNEL)
    except Exception:
        log.warning(
            "scheduler wake subscribe failed; falling back to interval sleep", exc_info=True
        )
        return await _sleep_interval_or_stop(interval, stop)

    wake = asyncio.Event()
    reader: asyncio.Task[None] | None = None

    async def _listen() -> None:
        try:
            async for message in pubsub.listen():
                if message.get("type") == "message":
                    wake.set()
                    return
        except Exception:
            log.warning("scheduler wake listen failed", exc_info=True)
            wake.set()

    reader = asyncio.create_task(_listen(), name="scheduler-wake")
    sleep_task = asyncio.create_task(asyncio.sleep(interval))
    wake_task = asyncio.create_task(wake.wait())
    stop_task = asyncio.create_task(stop.wait()) if stop is not None else None
    tasks = {sleep_task, wake_task}
    if stop_task is not None:
        tasks.add(stop_task)
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t
        return bool(stop is not None and stop.is_set())
    finally:
        if reader is not None and not reader.done():
            reader.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reader
        with contextlib.suppress(Exception):
            await pubsub.unsubscribe(SCHEDULER_WAKE_CHANNEL)
            await pubsub.aclose()


async def _takedown_loop(stop: asyncio.Event | None) -> None:
    """Independent periodic loop so collector ticks are not blocked by HTTP probes."""
    settings = get_settings()
    interval = max(5.0, settings.takedown_jobs_interval_seconds)
    log.info("takedown jobs loop started (interval=%ss)", interval)
    while stop is None or not stop.is_set():
        try:
            from koopa.takedowns.jobs import tick_takedowns

            counts = await tick_takedowns()
            if any(counts.values()):
                log.info("takedown jobs: %s", counts)
        except Exception:
            log.exception("takedown jobs failed")
        if stop is not None:
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
                return
            except TimeoutError:
                continue
        else:
            await asyncio.sleep(interval)


async def _misp_push_loop(stop: asyncio.Event | None) -> None:
    """Keep MISP current without anyone pressing Push (OpenCTI pulls TAXII on its own)."""
    from koopa.sharing.jobs import push_misp_all_tenants
    from koopa.sharing.settings import get_sharing_settings

    interval = max(60.0, get_sharing_settings().misp_push_interval_seconds)
    while stop is None or not stop.is_set():
        try:
            counts = await push_misp_all_tenants()
            if any(counts.values()):
                log.info("MISP push: %s", counts)
        except Exception:
            log.exception("MISP push loop failed")
        if await _sleep_interval_or_stop(interval, stop):
            return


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
    side_tasks = [
        asyncio.create_task(_takedown_loop(stop), name="takedown-jobs"),
        asyncio.create_task(_misp_push_loop(stop), name="misp-push"),
    ]
    try:
        while stop is None or not stop.is_set():
            try:
                await tick(wait=False)
            except Exception:
                log.exception("scheduler tick failed")
            if await _wait_interval_or_wake(settings.scheduler_interval_seconds, stop):
                return
    finally:
        for task in side_tasks:
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run())

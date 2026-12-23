"""Collector scheduler: due selection, locks, failures, API roles, RLS, run-now."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from sqlalchemy import select

from koopa.bus import get_redis
from koopa.collectors import CollectorContext, register
from koopa.core.models import CollectorRun, CollectorSchedule
from koopa.core.models.enums import Module, Role
from koopa.core.pipeline.events import RawEvent
from koopa.db import tenant_session
from koopa.scheduler import tick
from koopa.scheduler.cron import next_run_at, validate_cron
from koopa.scheduler.service import (
    ABANDONED_MSG,
    abandon_stale_runs,
    compute_next_run,
    ensure_schedules,
    execute_run,
    list_due_for_tenant,
    lock_key,
    lock_ttl_seconds,
    try_lock,
)

FAKE = "test.sched-fake"
FAKE_FAIL = "test.sched-fail"


@register
class _FakeOk:
    name: ClassVar[str] = FAKE
    module: ClassVar[Module] = Module.CORE
    schedule: ClassVar[str | None] = "*/5 * * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        if ctx.config.get("fail"):
            raise RuntimeError("configured failure")
        yield RawEvent(
            source=self.name,
            module=self.module,
            category="test-event",
            observables=[{"type": "domain-name", "value": "sched-test.example"}],
        )


@register
class _FakeFail:
    name: ClassVar[str] = FAKE_FAIL
    module: ClassVar[Module] = Module.CORE
    schedule: ClassVar[str | None] = "*/5 * * * *"

    async def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]:
        raise RuntimeError("always fails")
        yield  # pragma: no cover


@pytest.fixture(autouse=True)
async def _clean_locks():
    r = get_redis()
    async for key in r.scan_iter("koopa:scheduler:lock:*"):
        await r.delete(key)
    yield
    async for key in r.scan_iter("koopa:scheduler:lock:*"):
        await r.delete(key)


def test_validate_and_next_run():
    assert validate_cron("0 */6 * * *") == "0 */6 * * *"
    with pytest.raises(ValueError):
        validate_cron("not a cron")
    with pytest.raises(ValueError):
        validate_cron("0 0 0 0")  # not 5 fields
    base = datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    nxt = next_run_at("0 */6 * * *", base)
    assert nxt == datetime(2026, 1, 1, 6, 0, tzinfo=UTC)
    assert compute_next_run(FAKE, None, base) is not None
    # CT is scheduled (auto/crt.sh poll); no longer a pure streaming collector.
    assert compute_next_run("exposure.ct-stream", None, base) is not None


async def test_due_job_selection(client):
    tid = client.tenant_id
    async with tenant_session(tid) as s:
        await ensure_schedules(s, tid)
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        row.enabled = True
        row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
        row.run_requested = False
        due = await list_due_for_tenant(s)
        assert any(r.collector_name == FAKE for r in due)

        row.next_run_at = datetime.now(UTC) + timedelta(hours=1)
        due = await list_due_for_tenant(s)
        assert all(r.collector_name != FAKE or r.run_requested for r in due)

        row.run_requested = True
        due = await list_due_for_tenant(s)
        assert any(r.collector_name == FAKE and r.run_requested for r in due)

        row.run_requested = False
        row.enabled = False
        row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
        due = await list_due_for_tenant(s)
        assert all(r.collector_name != FAKE for r in due)


async def test_lock_prevents_double_run(client):
    tid = client.tenant_id
    assert await try_lock(tid, FAKE, 30)
    assert not await try_lock(tid, FAKE, 30)
    run = await execute_run(tid, FAKE, trigger="scheduled")
    assert run.error and "lock" in run.error.lower()
    await get_redis().delete(lock_key(tid, FAKE))
    run = await execute_run(tid, FAKE, trigger="scheduled")
    assert run.status == "ok"
    assert (run.event_count or 0) >= 1


async def test_failing_collector_recorded_others_continue(client):
    tid = client.tenant_id
    async with tenant_session(tid) as s:
        await ensure_schedules(s, tid)
        for name in (FAKE, FAKE_FAIL):
            row = (
                await s.execute(
                    select(CollectorSchedule).where(CollectorSchedule.collector_name == name)
                )
            ).scalar_one()
            row.enabled = True
            row.run_requested = True
            row.next_run_at = datetime.now(UTC)

    await tick()

    async with tenant_session(tid) as s:
        fail = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE_FAIL)
            )
        ).scalar_one()
        ok = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        assert fail.last_status == "error"
        assert fail.last_error and "always fails" in fail.last_error
        assert ok.last_status == "ok"
        assert (ok.last_event_count or 0) >= 1
        fail_runs = (
            (await s.execute(select(CollectorRun).where(CollectorRun.collector_name == FAKE_FAIL)))
            .scalars()
            .all()
        )
        assert any(r.status == "error" for r in fail_runs)


async def test_api_roles_and_run_now(client, make_client):
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    analyst = await make_client(Role.ANALYST, slug=client.slug)

    r = await viewer.get("/v1/collectors")
    assert r.status_code == 200
    names = {c["name"] for c in r.json()}
    assert FAKE in names

    assert (await viewer.put(f"/v1/collectors/{FAKE}", json={"enabled": False})).status_code == 403
    assert (await analyst.put(f"/v1/collectors/{FAKE}", json={"enabled": False})).status_code == 403
    assert (await client.put(f"/v1/collectors/{FAKE}", json={"enabled": True})).status_code == 200

    assert (await viewer.post(f"/v1/collectors/{FAKE}/run")).status_code == 403
    queued = await analyst.post(f"/v1/collectors/{FAKE}/run")
    assert queued.status_code == 200
    assert queued.json()["queued"] is True

    async with tenant_session(client.tenant_id) as s:
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        assert row.run_requested is True

    await tick()

    runs = await viewer.get(f"/v1/collectors/{FAKE}/runs")
    assert runs.status_code == 200
    assert runs.json()["total"] >= 1

    assert (await client.get("/v1/collectors/no.such.collector/runs")).status_code == 404
    assert (await client.put("/v1/collectors/no.such.collector", json={})).status_code == 404
    bad = await client.put(f"/v1/collectors/{FAKE}", json={"cron": "not-cron"})
    assert bad.status_code == 422


async def test_run_now_ok_when_wake_publish_fails(client, monkeypatch):
    async def boom() -> None:
        raise ConnectionError("redis down")

    monkeypatch.setattr("koopa.api.routes.collectors.publish_scheduler_wake", boom)
    assert (await client.put(f"/v1/collectors/{FAKE}", json={"enabled": True})).status_code == 200
    queued = await client.post(f"/v1/collectors/{FAKE}/run")
    assert queued.status_code == 200
    assert queued.json()["queued"] is True
    async with tenant_session(client.tenant_id) as s:
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        assert row.run_requested is True


async def test_wait_interval_falls_back_when_pubsub_fails(monkeypatch):
    from koopa.scheduler import _wait_interval_or_wake

    class BoomRedis:
        def pubsub(self):
            raise OSError("redis unavailable")

    monkeypatch.setattr("koopa.scheduler.get_redis", lambda: BoomRedis())
    stop = asyncio.Event()
    result = await _wait_interval_or_wake(0.05, stop)
    assert result is False


async def test_scheduler_run_survives_pubsub_failure(monkeypatch):
    from unittest.mock import AsyncMock

    from koopa.scheduler import run

    stop = asyncio.Event()
    ticks: list[int] = []

    async def fake_tick(wait: bool = True) -> None:
        ticks.append(1)
        if len(ticks) >= 2:
            stop.set()

    class BoomRedis:
        def pubsub(self):
            raise OSError("redis unavailable")

    async def fake_takedown(s: asyncio.Event | None) -> None:
        if s is not None:
            await s.wait()

    monkeypatch.setattr("koopa.scheduler.get_redis", lambda: BoomRedis())
    monkeypatch.setattr("koopa.scheduler.tick", fake_tick)
    monkeypatch.setattr("koopa.scheduler.abandon_stale_runs", AsyncMock())
    monkeypatch.setattr("koopa.scheduler._takedown_loop", fake_takedown)
    monkeypatch.setattr(
        "koopa.scheduler.get_settings",
        lambda: type(
            "S",
            (),
            {
                "scheduler_enabled": True,
                "scheduler_interval_seconds": 0.02,
                "scheduler_run_timeout": 30.0,
                "scheduler_concurrency": 2,
            },
        )(),
    )
    await run(stop)
    assert len(ticks) >= 2


async def test_scheduler_run_survives_db_not_ready(monkeypatch):
    from koopa.scheduler import run

    stop = asyncio.Event()

    async def fake_tick(wait: bool = True) -> None:
        stop.set()

    async def boom(*_a, **_k):
        raise OSError("the database system is starting up")

    monkeypatch.setattr("koopa.scheduler.tick", fake_tick)
    monkeypatch.setattr("koopa.scheduler.abandon_stale_runs", boom)
    monkeypatch.setattr("koopa.scheduler._takedown_loop", lambda s: asyncio.sleep(0))
    monkeypatch.setattr(
        "koopa.scheduler.get_settings",
        lambda: type(
            "S",
            (),
            {
                "scheduler_enabled": True,
                "scheduler_interval_seconds": 0.02,
                "scheduler_run_timeout": 30.0,
                "scheduler_concurrency": 2,
            },
        )(),
    )
    await run(stop)
    assert stop.is_set()


async def test_rls_schedule_isolation(client, other_client):
    async with tenant_session(client.tenant_id) as s:
        await ensure_schedules(s, client.tenant_id)
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        row.config = {"marker": "tenant-a"}

    async with tenant_session(other_client.tenant_id) as s:
        await ensure_schedules(s, other_client.tenant_id)
        rows = (await s.execute(select(CollectorSchedule))).scalars().all()
        assert all((r.config or {}).get("marker") != "tenant-a" for r in rows)

    a = await client.get("/v1/collectors")
    b = await other_client.get("/v1/collectors")
    a_cfg = next(c for c in a.json() if c["name"] == FAKE)["config"]
    b_cfg = next(c for c in b.json() if c["name"] == FAKE)["config"]
    assert a_cfg.get("marker") == "tenant-a"
    assert b_cfg.get("marker") != "tenant-a"


async def test_run_timeout(client, monkeypatch):
    from koopa.scheduler import service as svc

    async def slow(*_a, **_k):
        await asyncio.sleep(5)
        return 0

    monkeypatch.setattr(svc, "run_collector", slow)
    run = await execute_run(client.tenant_id, FAKE, timeout=0.2, trigger="manual")
    assert run.status == "timeout"
    # Lock must remain until Redis TTL so thread-backed work cannot overlap.
    assert await get_redis().exists(lock_key(client.tenant_id, FAKE))
    assert lock_ttl_seconds(0.2) >= 60


async def test_not_configured_is_skipped(client):
    run = await execute_run(
        client.tenant_id,
        "fraud.reports-file",
        config={},
        trigger="scheduled",
    )
    assert run.status == "skipped"
    assert run.error and "config.path" in run.error
    async with tenant_session(client.tenant_id) as s:
        sched = (
            await s.execute(
                select(CollectorSchedule).where(
                    CollectorSchedule.collector_name == "fraud.reports-file"
                )
            )
        ).scalar_one()
        assert sched.last_status == "skipped"
        assert sched.next_run_at is not None  # backed off to next cron slot


async def test_abandon_stale_running_runs(client):
    tid = client.tenant_id
    old = datetime.now(UTC) - timedelta(hours=2)
    async with tenant_session(tid) as s:
        await ensure_schedules(s, tid)
        s.add(
            CollectorRun(
                tenant_id=tid,
                collector_name=FAKE,
                trigger="scheduled",
                status="running",
                started_at=old,
            )
        )
        row = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        row.last_status = "running"

    n = await abandon_stale_runs()
    assert n >= 1
    async with tenant_session(tid) as s:
        runs = (
            (await s.execute(select(CollectorRun).where(CollectorRun.collector_name == FAKE)))
            .scalars()
            .all()
        )
        assert any(r.status == "error" and r.error == ABANDONED_MSG for r in runs)
        sched = (
            await s.execute(
                select(CollectorSchedule).where(CollectorSchedule.collector_name == FAKE)
            )
        ).scalar_one()
        assert sched.last_status == "error"
        assert sched.last_error == ABANDONED_MSG

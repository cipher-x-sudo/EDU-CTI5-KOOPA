"""Alert notifier: consumes finding-change events from Redis Streams."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import uuid

import httpx
from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy import select

from koopa.alerts.service import process_finding_change, retry_queued
from koopa.bus import get_redis
from koopa.config import get_settings
from koopa.core.models import Tenant
from koopa.db import admin_session

log = logging.getLogger("koopa.alerts.notifier")


async def ensure_group(redis: Redis) -> None:
    s = get_settings()
    try:
        await redis.xgroup_create(s.findings_stream, s.alerts_group, id="0", mkstream=True)
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


async def handle(fields: dict[str, str], client: httpx.AsyncClient) -> None:
    kind = fields.get("kind") or fields.get("change_kind")
    finding_id = fields.get("finding_id")
    tenant_id = fields.get("tenant_id")
    if not kind or not finding_id or not tenant_id:
        # Legacy ProcessResult payloads without change_kind — ignore for alerts.
        return
    if kind not in ("created", "escalated", "reopened"):
        return
    await process_finding_change(
        uuid.UUID(tenant_id), uuid.UUID(finding_id), kind, http_client=client
    )


async def run(batch: int = 50, block_ms: int = 5000, stop: asyncio.Event | None = None) -> None:
    s = get_settings()
    redis = get_redis()
    await ensure_group(redis)
    consumer = f"{socket.gethostname()}-{os.getpid()}"
    log.info("notifier %s consuming %s group=%s", consumer, s.findings_stream, s.alerts_group)
    pending = "0"
    async with httpx.AsyncClient() as client:
        while stop is None or not stop.is_set():
            # Periodically retry queued deliveries across tenants
            try:
                async with admin_session() as session:
                    tids = (await session.execute(select(Tenant.id))).scalars().all()
                for tid in tids:
                    await retry_queued(tid, client)
            except Exception:
                log.exception("retry_queued failed")

            resp = await redis.xreadgroup(
                s.alerts_group,
                consumer,
                {s.findings_stream: pending},
                count=batch,
                block=block_ms,
            )
            if not resp or not resp[0][1]:
                if pending == "0":
                    pending = ">"
                continue
            for msg_id, fields in resp[0][1]:
                try:
                    await handle(fields, client)
                except Exception:
                    log.exception("failed to handle alert event %s", msg_id)
                    await redis.xadd(f"{s.findings_stream}.dead", {**fields, "error_id": msg_id})
                await redis.xack(s.findings_stream, s.alerts_group, msg_id)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run())

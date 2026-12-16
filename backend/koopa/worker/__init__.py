"""Pipeline worker: consumes ``koopa.raw`` (consumer group), processes, emits findings."""

import asyncio
import json
import logging
import os
import socket
import uuid

from redis.asyncio import Redis
from redis.exceptions import ResponseError

from koopa.bus import get_redis, publish_finding, publish_finding_change
from koopa.config import get_settings
from koopa.core.pipeline.events import RawEvent
from koopa.core.pipeline.processor import process_event
from koopa.db import tenant_session

log = logging.getLogger("koopa.worker")


async def ensure_group(redis: Redis) -> None:
    s = get_settings()
    try:
        await redis.xgroup_create(s.raw_stream, s.worker_group, id="0", mkstream=True)
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


async def handle(fields: dict[str, str], redis: Redis) -> None:
    tenant_id = uuid.UUID(fields["tenant_id"])
    event = RawEvent.model_validate_json(fields["event"])
    async with tenant_session(tenant_id) as session:
        result = await process_event(session, tenant_id, event)
    # Publish only after commit (tenant_session exited).
    if result.finding_id:
        await publish_finding(tenant_id, json.loads(result.model_dump_json()), redis)
        if result.change_kind:
            await publish_finding_change(tenant_id, result.finding_id, result.change_kind, redis)


async def run(batch: int = 50, block_ms: int = 5000, stop: asyncio.Event | None = None) -> None:
    s = get_settings()
    redis = get_redis()
    await ensure_group(redis)
    consumer = f"{socket.gethostname()}-{os.getpid()}"
    log.info("worker %s consuming %s", consumer, s.raw_stream)
    pending = "0"  # first drain this consumer's un-acked messages, then new ones
    while stop is None or not stop.is_set():
        resp = await redis.xreadgroup(
            s.worker_group, consumer, {s.raw_stream: pending}, count=batch, block=block_ms
        )
        if not resp or not resp[0][1]:
            if pending == "0":
                pending = ">"
            continue
        for msg_id, fields in resp[0][1]:
            try:
                await handle(fields, redis)
            except Exception:  # keep the worker alive; message goes to the dead-letter stream
                log.exception("failed to process %s", msg_id)
                await redis.xadd(f"{s.raw_stream}.dead", {**fields, "error_id": msg_id})
            await redis.xack(s.raw_stream, s.worker_group, msg_id)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    asyncio.run(run())

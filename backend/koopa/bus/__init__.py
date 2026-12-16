"""Event bus on Redis Streams.

* ``koopa.raw``      — RawEvents from collectors, consumed by pipeline workers.
* ``koopa.findings`` — new/updated findings, consumed by response, alerting, AI analyst.
"""

import json
import uuid
from functools import lru_cache
from typing import Any

from redis.asyncio import Redis

from koopa.config import get_settings
from koopa.core.pipeline.events import RawEvent

MAX_STREAM_LEN = 1_000_000


@lru_cache
def get_redis() -> Redis:
    # socket_timeout must exceed XREADGROUP block (workers/notifier use ~5s).
    return Redis.from_url(
        get_settings().redis_url,
        decode_responses=True,
        socket_timeout=30,
        socket_connect_timeout=5,
    )


async def publish_raw(tenant_id: uuid.UUID, event: RawEvent, redis: Redis | None = None) -> str:
    redis = redis or get_redis()
    return await redis.xadd(
        get_settings().raw_stream,
        {"tenant_id": str(tenant_id), "event": event.model_dump_json()},
        maxlen=MAX_STREAM_LEN,
        approximate=True,
    )


async def publish_finding(
    tenant_id: uuid.UUID, payload: dict[str, Any], redis: Redis | None = None
) -> str:
    redis = redis or get_redis()
    return await redis.xadd(
        get_settings().findings_stream,
        {"tenant_id": str(tenant_id), "finding": json.dumps(payload, default=str)},
        maxlen=MAX_STREAM_LEN,
        approximate=True,
    )


async def publish_finding_change(
    tenant_id: uuid.UUID,
    finding_id: uuid.UUID,
    kind: str,
    redis: Redis | None = None,
) -> str:
    """Outbox event for the alert notifier (call only after the DB transaction commits)."""
    redis = redis or get_redis()
    return await redis.xadd(
        get_settings().findings_stream,
        {
            "tenant_id": str(tenant_id),
            "finding_id": str(finding_id),
            "kind": kind,
        },
        maxlen=MAX_STREAM_LEN,
        approximate=True,
    )


async def publish_changes(
    tenant_id: uuid.UUID,
    results: list[Any],
    redis: Redis | None = None,
) -> int:
    """Publish alert outbox events for process_event results that have a change_kind.

    Call only after the DB transaction that wrote the findings has committed.
    """
    n = 0
    for res in results:
        finding_id = getattr(res, "finding_id", None)
        kind = getattr(res, "change_kind", None)
        if finding_id is None and isinstance(res, dict):
            finding_id = res.get("finding_id")
            kind = res.get("change_kind")
        if finding_id and kind:
            await publish_finding_change(tenant_id, uuid.UUID(str(finding_id)), str(kind), redis)
            n += 1
    return n


async def commit_and_publish_changes(
    session: Any,
    tenant_id: uuid.UUID,
    results: list[Any],
    redis: Redis | None = None,
) -> int:
    """Commit ``session`` first, then publish finding-change events.

    FastAPI runs BackgroundTasks *before* yield-dependency teardown (session commit).
    Routes that use ``Depends(get_session)`` must call this instead of deferring
    ``publish_changes`` to a background task.
    """
    await session.commit()
    return await publish_changes(tenant_id, results, redis)

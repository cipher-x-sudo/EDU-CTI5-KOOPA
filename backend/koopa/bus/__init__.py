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
    return Redis.from_url(get_settings().redis_url, decode_responses=True)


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

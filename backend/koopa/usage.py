"""Per-workspace daily budgets for shared paid services (LLM, sandbox, search API).

API keys for Apify, the LLM and so on are shared by every workspace, so one workspace
must not be able to spend them all. Limits live in ``tenants.settings["limits"]``
(missing or ``null`` = unlimited); counters are Redis keys that expire after two days.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from koopa.bus import get_redis
from koopa.config import get_settings
from koopa.core.models import Tenant
from koopa.db import system_session

KINDS = {
    "llm_calls_per_day": "LLM calls (AI Analyst, sandbox classification)",
    "sandbox_pages_per_day": "Pages opened in the Obscura sandbox",
    "search_queries_per_day": "Search API queries (Google CSE / Apify dorks)",
}


def _key(tenant_id: uuid.UUID, kind: str) -> str:
    return f"koopa:usage:{tenant_id}:{kind}:{datetime.now(UTC):%Y%m%d}"


def clean_limits(raw: dict[str, Any] | None) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for kind in KINDS:
        v = (raw or {}).get(kind)
        if v is None or v == "":
            out[kind] = None
            continue
        n = int(v)
        if n < 0:
            raise ValueError(f"{kind} must be >= 0")
        out[kind] = n
    return out


async def get_limits(tenant_id: uuid.UUID) -> dict[str, int | None]:
    async with system_session() as s:
        t = await s.get(Tenant, tenant_id)
        return clean_limits(((t.settings or {}) if t else {}).get("limits"))


async def used_today(tenant_id: uuid.UUID) -> dict[str, int]:
    redis = get_redis()
    vals = await redis.mget([_key(tenant_id, k) for k in KINDS])
    return {k: int(v or 0) for k, v in zip(KINDS, vals, strict=True)}


async def take(tenant_id: uuid.UUID, kind: str, n: int = 1) -> int:
    """Reserve up to ``n`` units of today's budget; returns how many were granted."""
    if n <= 0:
        return 0
    limit = (await get_limits(tenant_id)).get(kind)
    redis = get_redis()
    key = _key(tenant_id, kind)
    total = int(await redis.incrby(key, n))
    await redis.expire(key, 2 * 86400)
    if limit is None or total <= limit:
        return n
    over = min(n, total - limit)
    await redis.decrby(key, over)
    return n - over


# Global AI slots: a Redis sorted set of slot tokens scored by expiry time.
_SLOTS_KEY = "koopa:ai:slots"
_ACQUIRE = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('ZADD', KEYS[1], ARGV[2], ARGV[4])
  return 1
end
return 0
"""


@contextlib.asynccontextmanager
async def ai_slot():
    """Wait for one of ``KOOPA_AI_MAX_PARALLEL`` AI slots (shared by every process)."""
    settings = get_settings()
    redis = get_redis()
    token = uuid.uuid4().hex
    while True:
        now = time.time()
        got = await redis.eval(
            _ACQUIRE,
            1,
            _SLOTS_KEY,
            now,
            now + settings.ai_slot_ttl,
            max(1, settings.ai_max_parallel),
            token,
        )
        if got:
            break
        await asyncio.sleep(0.5)  # a slot frees when another AI call finishes
    try:
        yield
    finally:
        await redis.zrem(_SLOTS_KEY, token)


class MeteredProvider:
    """Wraps an LLM provider so each call counts against the workspace's daily budget."""

    def __init__(self, provider: Any, tenant_id: uuid.UUID) -> None:
        self._p = provider
        self.tenant_id = tenant_id
        self.name = getattr(provider, "name", None)
        self.model = getattr(provider, "model", None)

    async def complete(self, request: Any) -> Any:
        from koopa.modules.analyst.llm import LLMError

        if not await take(self.tenant_id, "llm_calls_per_day"):
            raise LLMError("daily LLM limit reached for this workspace")
        async with ai_slot():
            return await self._p.complete(request)

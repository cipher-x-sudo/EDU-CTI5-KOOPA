"""Per-workspace daily budgets for shared paid services (LLM, sandbox, search API).

API keys for Apify, the LLM and so on are shared by every workspace, so one workspace
must not be able to spend them all. Limits live in ``tenants.settings["limits"]``
(missing or ``null`` = unlimited); counters are Redis keys that expire after two days.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from koopa.bus import get_redis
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
        return await self._p.complete(request)

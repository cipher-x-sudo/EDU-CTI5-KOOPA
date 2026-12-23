"""AI calls share KOOPA_AI_MAX_PARALLEL slots; the rest queue until one finishes."""

import asyncio

from koopa.bus import get_redis
from koopa.config import get_settings
from koopa.usage import _SLOTS_KEY, ai_slot


async def test_at_most_n_ai_calls_at_once(monkeypatch):
    monkeypatch.setattr(get_settings(), "ai_max_parallel", 2)
    await get_redis().delete(_SLOTS_KEY)
    running = peak = done = 0

    async def call():
        nonlocal running, peak, done
        async with ai_slot():
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.2)
            running -= 1
            done += 1

    await asyncio.gather(*(call() for _ in range(5)))
    assert (peak, done) == (2, 5)
    assert await get_redis().zcard(_SLOTS_KEY) == 0  # every slot handed back


async def test_expired_slot_is_reclaimed(monkeypatch):
    """A process that died mid-call does not hold its slot forever."""
    monkeypatch.setattr(get_settings(), "ai_max_parallel", 1)
    redis = get_redis()
    await redis.delete(_SLOTS_KEY)
    await redis.zadd(_SLOTS_KEY, {"dead-process": 1})  # expired long ago
    async with asyncio.timeout(3):
        async with ai_slot():
            pass

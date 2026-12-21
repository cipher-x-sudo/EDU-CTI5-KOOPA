"""CT auto fallback, incremental crt.sh high-water, and verify status honesty."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from koopa.collectors import CollectorContext, NotConfigured
from koopa.modules.exposure.collectors import CTStreamCollector
from koopa.modules.exposure.ct import (
    CrtshSource,
    CTEntry,
    FakeCTSource,
    certstream_failure_cached,
    mark_certstream_unreachable,
    parse_crtsh_row,
)
from koopa.modules.exposure.resolver import FakeResolver, FallbackResolver, build_resolver
from koopa.verify.harness import classify_verify_status

ASSETS = [
    {
        "id": str(uuid.uuid4()),
        "type": "domain",
        "value": "meezanbank.com",
        "criticality": 5,
    },
    {
        "id": str(uuid.uuid4()),
        "type": "brand",
        "value": "Meezan Bank",
        "attributes": {"aliases": ["Meezan"]},
        "criticality": 5,
    },
]


def _row(i: int, host: str) -> dict:
    return {
        "id": i,
        "common_name": host,
        "name_value": host,
        "issuer_name": "Test CA",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2027-01-01T00:00:00",
        "serial_number": f"s{i}",
    }


@pytest.mark.parametrize(
    ("events", "source_ok", "source_error", "want"),
    [
        (3, True, None, "ok"),
        (0, True, None, "ok-empty"),
        (0, False, "crt.sh 502", "not-verified"),
        (0, None, "timeout", "not-verified"),
        (2, False, "partial", "ok"),  # had data despite later error note
    ],
)
def test_classify_verify_status(events, source_ok, source_error, want):
    status, note = classify_verify_status(
        events=events, source_ok=source_ok, source_error=source_error
    )
    assert status == want
    if want == "not-verified":
        assert note.startswith("source error:")


async def test_crtsh_incremental_skips_old_ids():
    rows = [
        _row(30, "meezan-login.top"),
        _row(20, "meezanbnak.com"),
        _row(10, "old.example"),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=rows, headers={"content-type": "application/json"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        src = CrtshSource(
            ["meezan"], limit=10, after_id=15, client=client, base_url="https://crt.sh/"
        )
        entries = [e async for e in src.entries()]
    assert src.ok
    assert src.high_water_id == 30
    hosts = {d for e in entries for d in e.domains}
    assert "meezan-login.top" in hosts
    assert "meezanbnak.com" in hosts
    assert "old.example" not in hosts  # id 10 <= after_id 15
    assert src.rows_new == 2


async def test_crtsh_source_marks_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="bad gateway")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        src = CrtshSource(["x"], limit=5, client=client, base_url="https://crt.sh/")
        entries = [e async for e in src.entries()]
    assert entries == []
    assert src.ok is False
    assert src.error


async def test_crtsh_empty_404_is_ok_not_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        src = CrtshSource(["none"], limit=5, client=client, base_url="https://crt.sh/")
        entries = [e async for e in src.entries()]
    assert entries == []
    assert src.ok is True
    assert src.error is None


async def test_certstream_failure_cache_skips_probe():
    mark_certstream_unreachable()
    assert await certstream_failure_cached(None) is True
    with (
        patch(
            "koopa.modules.exposure.collectors.probe_certstream",
            new=AsyncMock(return_value="should not run"),
        ) as probe,
        patch(
            "koopa.modules.exposure.collectors.load_crtsh_state",
            new=AsyncMock(return_value={}),
        ),
    ):
        col = CTStreamCollector()
        ctx = CollectorContext(
            tenant_id=uuid.uuid4(),
            assets=ASSETS,
            config={"ct_backend": "auto"},
        )
        source, backend = await col._resolve_source({"ct_backend": "auto"}, ctx, remaining=60.0)
    assert backend == "crtsh"
    probe.assert_not_called()


async def test_auto_falls_back_to_crtsh_when_certstream_probe_fails():
    rows = [_row(99, "meezan-secure-login.top")]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=rows, headers={"content-type": "application/json"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        crtsh = CrtshSource(
            ["meezan"], limit=5, client=client, base_url="https://crt.sh/", after_id=None
        )
        col = CTStreamCollector()
        with (
            patch(
                "koopa.modules.exposure.collectors.probe_certstream",
                new=AsyncMock(return_value="TimeoutError: "),
            ),
            patch.object(col, "_crtsh_source", return_value=crtsh),
            patch(
                "koopa.modules.exposure.collectors.load_crtsh_state",
                new=AsyncMock(return_value={}),
            ),
            patch(
                "koopa.modules.exposure.collectors.save_crtsh_state",
                new=AsyncMock(),
            ),
        ):
            ctx = CollectorContext(
                tenant_id=uuid.uuid4(),
                assets=ASSETS,
                config={"ct_backend": "auto", "ct_min_score": 0.7},
            )
            events = [e async for e in col.run(ctx)]
    assert any("auto→crtsh" in n for n in col.notes)
    assert col.source_ok is True
    assert events
    assert events[0].observables[0].value == "meezan-secure-login.top"


async def test_auto_raises_not_configured_when_both_fail():
    import koopa.modules.exposure.ct as ct_mod
    from koopa.bus import get_redis
    from koopa.modules.exposure.ct import CERTSTREAM_DOWN_KEY

    ct_mod._certstream_down_until = 0.0
    await get_redis().delete(CERTSTREAM_DOWN_KEY)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="bad")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        crtsh = CrtshSource(["x"], limit=3, client=client, base_url="https://crt.sh/")
        col = CTStreamCollector()
        with (
            patch(
                "koopa.modules.exposure.collectors.probe_certstream",
                new=AsyncMock(return_value="TimeoutError: blocked"),
            ),
            patch(
                "koopa.modules.exposure.collectors.certstream_failure_cached",
                new=AsyncMock(return_value=False),
            ),
            patch.object(col, "_crtsh_source", return_value=crtsh),
            patch(
                "koopa.modules.exposure.collectors.load_crtsh_state",
                new=AsyncMock(return_value={}),
            ),
            patch(
                "koopa.modules.exposure.collectors.save_crtsh_state",
                new=AsyncMock(),
            ),
            patch(
                "koopa.modules.exposure.collectors.cache_certstream_unreachable",
                new=AsyncMock(),
            ),
        ):
            ctx = CollectorContext(
                tenant_id=uuid.uuid4(),
                assets=ASSETS,
                config={"ct_backend": "auto"},
            )
            with pytest.raises(NotConfigured, match="certstream failed.*crt.sh failed"):
                [e async for e in col.run(ctx)]


async def test_certstream_down_cache_skips_probe():
    from koopa.bus import get_redis
    from koopa.modules.exposure.ct import CERTSTREAM_DOWN_KEY

    redis = get_redis()
    await redis.set(CERTSTREAM_DOWN_KEY, "1", ex=60)
    crtsh = CrtshSource(["meezan"], limit=5, base_url="https://crt.sh/", after_id=None)
    col = CTStreamCollector()
    try:
        with (
            patch(
                "koopa.modules.exposure.collectors.probe_certstream",
                new=AsyncMock(return_value=None),
            ) as probe,
            patch.object(col, "_crtsh_source", return_value=crtsh),
            patch(
                "koopa.modules.exposure.collectors.load_crtsh_state",
                new=AsyncMock(return_value={}),
            ),
        ):
            cfg = {"ct_backend": "auto", "certstream_url": "wss://example.test/"}
            ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS, config=cfg)
            _src, backend = await col._resolve_source(cfg, ctx, remaining=60.0)
        probe.assert_not_called()
        assert backend == "crtsh"
        assert any("certstream_down cached" in n for n in col.notes)
    finally:
        await redis.delete(CERTSTREAM_DOWN_KEY)


async def test_injected_source_still_works():
    entry = CTEntry(
        domains=["meezan-phish.top"],
        fingerprint="ab" * 32,
        issuer="Test",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
    )
    col = CTStreamCollector(FakeCTSource([entry]))
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS, config={"ct_min_score": 0.7})
    events = [e async for e in col.run(ctx)]
    assert len(events) == 1
    assert col.source_ok is True


async def test_dns_fallback_on_timeout():
    class TimeoutResolver:
        async def resolve(self, domain: str):
            from koopa.modules.exposure.resolver import DnsResult

            return DnsResult(domain, status="timeout", error="timeout")

    fallback = FakeResolver({"lookalike.example": {"A": ["198.51.100.1"]}})
    wrapped = FallbackResolver(TimeoutResolver(), fallback)
    res = await wrapped.resolve("lookalike.example")
    assert res.registered and res.a == ["198.51.100.1"]
    assert wrapped.fallback_used == 1


def test_build_resolver_wraps_fallback_by_default():
    r = build_resolver(
        {
            "dns_timeout": 1.0,
            "dns_fallback_on_timeout": True,
            "dns_nameservers": ["1.1.1.1", "8.8.8.8"],
        }
    )
    assert isinstance(r, FallbackResolver)
    r2 = build_resolver(
        {"dns_nameservers": [], "dns_fallback_on_timeout": True, "dns_timeout": 1.0}
    )
    assert isinstance(r2, FallbackResolver)


def test_parse_crtsh_row_keeps_id():
    e = parse_crtsh_row(_row(42, "example-lookalike.test"))
    assert e is not None
    assert e.extra.get("crtsh_id") == 42


async def test_ct_stream_wall_clock_cap_yields_then_source_failed():
    """Slow source: emit one hit, then hang — wall clock raises SourceFailed with events kept."""
    import asyncio

    from koopa.collectors import SourceFailed

    first = CTEntry(
        domains=["meezan-slow-hit.top"],
        fingerprint="cd" * 32,
        issuer="Test",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
    )
    second = CTEntry(
        domains=["meezan-never.top"],
        fingerprint="ef" * 32,
        issuer="Test",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
    )

    class SlowSource:
        async def entries(self):
            yield first
            await asyncio.sleep(5.0)
            yield second

    col = CTStreamCollector(SlowSource())
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=ASSETS,
        config={"ct_min_score": 0.7, "ct_max_run_seconds": 0.3},
    )
    events = []
    with pytest.raises(SourceFailed, match="timeout after"):
        async for e in col.run(ctx):
            events.append(e)
    assert len(events) == 1
    assert events[0].observables[0].value == "meezan-slow-hit.top"
    assert col.source_error and "timeout after" in col.source_error


async def test_ct_stream_hard_timeout_cancels_hung_source():
    """Hang inside entries() before any yield — asyncio.timeout must abort the run."""
    import asyncio
    import time

    from koopa.collectors import SourceFailed

    class HungSource:
        async def entries(self):
            await asyncio.sleep(60.0)
            if False:  # pragma: no cover — never yields
                yield CTEntry(
                    domains=["never.example"],
                    fingerprint="aa" * 32,
                    issuer="Test",
                    not_before=datetime(2026, 1, 1, tzinfo=UTC),
                )

    col = CTStreamCollector(HungSource())
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=ASSETS,
        config={"ct_min_score": 0.7, "ct_max_run_seconds": 0.2},
    )
    t0 = time.monotonic()
    with pytest.raises(SourceFailed, match="timeout after"):
        async for _ in col.run(ctx):
            pass
    elapsed = time.monotonic() - t0
    # Soft remaining() never runs; hard cap is max_run + 5 ≈ 5.2s.
    assert elapsed < 8.0
    assert col.source_error and "timeout after" in col.source_error


async def test_certstream_listen_window_end_is_not_a_failure(monkeypatch):
    """A live certstream never ends; reaching the listen window after certificates is ok."""
    import asyncio

    hit = CTEntry(
        domains=["meezan-window-hit.top"],
        fingerprint="ab" * 32,
        issuer="Test",
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
    )

    class LiveStream:
        async def entries(self):
            while True:
                yield hit
                await asyncio.sleep(0.05)

    col = CTStreamCollector()

    async def resolve(cfg, ctx, remaining):
        return LiveStream(), "certstream"

    monkeypatch.setattr(col, "_resolve_source", resolve)
    ctx = CollectorContext(
        tenant_id=uuid.uuid4(),
        assets=ASSETS,
        config={"ct_min_score": 0.7, "ct_max_run_seconds": 0.3, "ct_backend": "certstream"},
    )
    events = [e async for e in col.run(ctx)]
    assert [e.observables[0].value for e in events] == ["meezan-window-hit.top"]
    assert col.stats["certificates"] > 1
    assert any("listened" in n for n in col.notes)

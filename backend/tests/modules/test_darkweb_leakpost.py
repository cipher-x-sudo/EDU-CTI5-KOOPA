"""darkweb.inspect: tracker screenshot of the leak post -> AI rating -> finding score."""

import json

import httpx
import pytest

from koopa.collectors import CollectorContext
from koopa.core.models import Finding
from koopa.db import tenant_session
from koopa.modules.analyst.llm import FakeProvider
from koopa.modules.darkweb import leakpost
from koopa.modules.darkweb.collectors import LeakPostInspectCollector
from koopa.modules.darkweb.feed import FakeRansomwareFeed, parse_victim_record
from koopa.modules.darkweb.models import DarkwebMention
from koopa.scheduler.service import tenant_assets_snapshot

SHOT = "https://images.ransomware.live/victims/demo.png"
PNG = b"\x89PNG\r\n\x1a\nfake"
RATING = {
    "kind": "data_published",
    "names_victim": True,
    "data_published": True,
    "data_types": ["customer records", "CNIC scans"],
    "data_volume": "120 GB",
    "risk": "critical",
    "confidence": 0.9,
    "summary": "Group posted Demo Bank customer records.",
    "reasons": ["Demo Bank logo in the post"],
}


def _http(routes: dict[str, httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: routes.get(str(req.url), httpx.Response(404)))
    )


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        (SHOT, True),
        ("https://ransomware.live/x.png", True),
        ("http://images.ransomware.live/x.png", False),
        ("https://evilransomware.live/x.png", False),
        ("https://ransomware.live.evil.com/x.png", False),
        ("https://169.254.169.254/latest", False),
        (None, False),
    ],
)
def test_allowed_url(url, ok):
    assert leakpost.allowed_url(url) is ok


async def test_fetch_image_checks_type_size_and_redirects():
    big = b"x" * (leakpost.MAX_IMAGE + 1)
    http = _http(
        {
            SHOT: httpx.Response(200, content=PNG, headers={"content-type": "image/png"}),
            SHOT + "?html": httpx.Response(
                200, text="<html>", headers={"content-type": "text/html"}
            ),
            SHOT + "?big": httpx.Response(200, content=big, headers={"content-type": "image/png"}),
            SHOT + "?r": httpx.Response(302, headers={"location": "http://10.0.0.1/"}),
        }
    )
    assert await leakpost.fetch_image(SHOT, client=http) == (PNG, "image/png")
    for suffix, msg in (("?html", "not an image"), ("?big", "too large"), ("?r", "HTTP 302")):
        with pytest.raises(leakpost.FetchError, match=msg):
            await leakpost.fetch_image(SHOT + suffix, client=http)


def test_feed_keeps_screenshot_but_not_infostealer():
    rec = parse_victim_record(
        {"victim": "X", "group": "g", "screenshot": SHOT, "infostealer": {"users": 3}},
        source="ransomware.live",
        snippet_max=100,
    )
    assert rec.raw["screenshot"] == SHOT and "infostealer" not in rec.raw


async def test_rate_sends_image_and_normalizes():
    fake = FakeProvider([FakeProvider.json({**RATING, "risk": "bogus", "confidence": 7})])
    out = await leakpost.rate(PNG, "image/png", {"customer": "Demo Bank"}, fake)
    assert out["risk"] == "low" and out["confidence"] == 1.0
    [req] = fake.requests
    assert req.messages[0]["content"][1]["source"]["media_type"] == "image/png"


async def _demo_mention(client, item):
    for a in (
        {"type": "brand", "value": "Demo Bank", "criticality": 5},
        {"type": "domain", "value": "demobank.com.pk", "criticality": 5},
    ):
        assert (await client.post("/v1/assets", json=a)).status_code == 201
    r = await client.post(
        "/v1/darkweb/import?filename=m.json&process=true",
        content=json.dumps([item]).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 201 and r.json()["created"] == 1, r.text
    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    return CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})


async def test_collector_rates_screenshot_and_sets_score(client):
    item = {"victim": "Demo Bank", "group": "lockbit", "domain": "demobank.com.pk"}
    ctx = await _demo_mention(client, {**item, "screenshot": SHOT})
    http = _http({SHOT: httpx.Response(200, content=PNG, headers={"content-type": "image/png"})})
    col = LeakPostInspectCollector(
        provider=FakeProvider([FakeProvider.json(RATING)]), http=http, feed=FakeRansomwareFeed()
    )
    assert [e async for e in col.run(ctx)] == []
    assert (col.stats["checked"], col.stats["failed"]) == (1, 0)

    async with tenant_session(client.tenant_id) as s:
        m = (await s.execute(DarkwebMention.__table__.select())).one()
        f = await s.get(Finding, m.finding_id)
        ins = f.evidence["inspection"]
        assert ins["source"] == "leak-post" and ins["url"] == SHOT
        assert ins["screenshot"].startswith("data:image/png;base64,")
        assert ins["ai"]["data_types"] == ["customer records", "CNIC scans"]
        assert (f.risk_score, f.severity) == (90, "critical")
        assert m.evidence["ai_risk"] == "critical"

    # Rated within recheck_days: left alone.
    col2 = LeakPostInspectCollector(provider=FakeProvider(), http=http, feed=FakeRansomwareFeed())
    _ = [e async for e in col2.run(ctx)]
    assert col2.stats["checked"] == 0


async def test_collector_looks_up_screenshot_for_older_mentions(client):
    item = {"victim": "Demo Bank", "group": "lockbit", "domain": "demobank.com.pk"}
    ctx = await _demo_mention(client, item)
    tracked = parse_victim_record(
        {**item, "screenshot": SHOT}, source="ransomware.live", snippet_max=100
    )
    http = _http({SHOT: httpx.Response(200, content=PNG, headers={"content-type": "image/png"})})
    col = LeakPostInspectCollector(provider=None, http=http, feed=FakeRansomwareFeed([tracked]))
    _ = [e async for e in col.run(ctx)]
    async with tenant_session(client.tenant_id) as s:
        m = (await s.execute(DarkwebMention.__table__.select())).one()
        assert m.evidence["screenshot_url"] == SHOT
        ins = (await s.get(Finding, m.finding_id)).evidence["inspection"]
        assert ins["status"] == "ok" and "ai" not in ins

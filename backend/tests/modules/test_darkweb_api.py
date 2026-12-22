"""Dark Web API: status, import, mentions, RLS, Tor NotConfigured."""

import json

import pytest

from koopa.collectors import CollectorContext, NotConfigured
from koopa.modules.darkweb.collectors import OnionWatchCollector
from koopa.verify.harness import _hbl_assets


async def _asset(client, **kwargs):
    r = await client.post("/v1/assets", json=kwargs)
    assert r.status_code == 201, r.text
    return r.json()


async def test_status_and_import(client):
    await _asset(
        client,
        type="vendor",
        value="Demo Payments Ltd",
        criticality=4,
        attributes={"domains": ["demopayments.example.invalid"]},
    )
    await _asset(
        client, type="brand", value="Demo Bank", criticality=5, attributes={"aliases": ["DemoBank"]}
    )
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)

    status = (await client.get("/v1/darkweb/status")).json()
    assert status["sources"]["ransomware_feed"] is True
    assert status["sources"]["tor_enabled"] is False
    assert status["sources"]["telegram"] is False

    payload = [
        {
            "victim": "Demo Payments Ltd",
            "group": "group-a",
            "domain": "demopayments.example.invalid",
            "snippet": "vendor listing",
            "url": "https://example.invalid/x",
        },
        {
            "victim": "DemoBanking Solutions",
            "group": "group-b",
            "domain": "demobanking.example.invalid",
            "snippet": "near miss",
        },
    ]
    r = await client.post(
        "/v1/darkweb/import?filename=mentions.json&process=true",
        content=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["created"] >= 1
    assert body["rejected"] >= 1
    assert any("DemoBanking" in (x.get("victim") or "") for x in body["rejected_near_misses"])

    page = (await client.get("/v1/darkweb/mentions")).json()
    assert page["total"] >= 1
    assert all("dump" not in str(i).lower() for i in page["items"])
    assert all(i["finding_id"] for i in page["items"])  # linked via the finding's mention_id
    one = (await client.get(f"/v1/darkweb/mentions/{page['items'][0]['id']}")).json()
    assert one["finding_id"] == page["items"][0]["finding_id"]
    cats = {i["category"] for i in page["items"]}
    assert "vendor-breach" in cats


async def test_rls_mentions(client, other_client):
    await _asset(client, type="domain", value="demobank.com.pk", criticality=5)
    await client.post(
        "/v1/darkweb/import?filename=m.json",
        content=json.dumps(
            [{"victim": "Demo Bank", "group": "g", "domain": "demobank.com.pk", "snippet": "x"}]
        ).encode(),
    )
    r = await other_client.get("/v1/darkweb/mentions")
    assert r.status_code == 200
    assert r.json()["total"] == 0


async def test_onion_not_configured_when_tor_off():
    col = OnionWatchCollector()
    ctx = CollectorContext(
        tenant_id=__import__("uuid").uuid4(),
        assets=_hbl_assets("HBL", ["hbl.com"]),
        config={},
    )
    with pytest.raises(NotConfigured, match="TOR_ENABLED"):
        _ = [e async for e in col.run(ctx)]


async def test_onion_watch_fetches_sites_concurrently_and_matches(client):
    from koopa.db import tenant_session
    from koopa.scheduler.service import tenant_assets_snapshot

    await _asset(client, type="domain", value="demopayments.example.invalid", criticality=5)
    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    page = "<ul><li>Demo Payments Ltd | demopayments.example.invalid</li></ul>"
    ctx = CollectorContext(
        tenant_id=client.tenant_id,
        assets=assets,
        config={
            "fake": True,
            # example-leak-a has a page; example-leak-b has none and must just be skipped.
            "pages": {"http://exampleleakaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/": page},
        },
    )
    events = [e async for e in OnionWatchCollector().run(ctx)]
    assert len(events) >= 1

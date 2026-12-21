"""End-to-end tests of the CTI core through the API (PostgreSQL + RLS + Redis)."""

import uuid

from koopa.core.models.enums import Role

BRAND_ASSETS = [
    {"type": "domain", "value": "meezanbank.com", "criticality": 5},
    {
        "type": "brand",
        "value": "Meezan Bank",
        "attributes": {"aliases": ["Meezan"]},
        "criticality": 5,
    },
]


def phishing_event(domain: str, ip: str = "198.51.100.10", **signals):
    return {
        "source": "test",
        "module": "brand",
        "category": "phishing-site",
        "observables": [
            {"type": "url", "value": f"https://{domain}/login"},
            {"type": "ipv4-addr", "value": ip},
        ],
        "signals": {"live": True, "credential_harvesting": True, **signals},
        "evidence": {"screenshot": f"s3://evidence/{domain}.png"},
    }


async def setup_assets(client):
    for a in BRAND_ASSETS:
        r = await client.post("/v1/assets", json=a)
        assert r.status_code == 201, r.text


async def ingest(client, *events):
    r = await client.post("/v1/events?mode=sync", json=list(events))
    assert r.status_code == 202, r.text
    return r.json()


async def test_health(client):
    assert (await client.get("/health")).json()["status"] == "ok"
    assert (await client.get("/ready")).json() == {"database": "ok", "redis": "ok"}


async def test_auth_required(app):
    from httpx import ASGITransport, AsyncClient

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as anon:
        assert (await anon.get("/v1/findings")).status_code == 401
        r = await anon.get("/v1/findings", headers={"X-API-Key": "kpa_bad_key"})
        assert r.status_code == 401


async def test_phishing_event_becomes_critical_finding(client):
    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezanbank-secure.top"))
    assert res["accepted"] and res["created"]
    assert res["severity"] == "critical"

    finding = (await client.get(f"/v1/findings/{res['finding_id']}")).json()
    assert finding["match"]["kind"] == "combosquat"
    assert finding["evidence"]["screenshot"].endswith(".png")
    types = sorted(e["type"] for e in finding["entities"])
    assert types == ["domain-name", "ipv4-addr", "url"]  # host derived from the URL


async def test_replay_is_deduplicated(client):
    await setup_assets(client)
    ev = phishing_event("meezanbnak.com")
    [first] = await ingest(client, ev)
    [second] = await ingest(client, ev)
    assert first["finding_id"] == second["finding_id"]
    assert second["created"] is False
    f = (await client.get(f"/v1/findings/{first['finding_id']}")).json()
    assert f["occurrences"] == 2


async def test_official_and_unrelated_domains_are_dropped(client):
    await setup_assets(client)
    official, unrelated = await ingest(
        client, phishing_event("login.meezanbank.com"), phishing_event("example.org")
    )
    assert not official["accepted"] and official["reason"] == "official asset, not abuse"
    assert not unrelated["accepted"] and unrelated["reason"] == "no matching asset"


async def test_resolved_finding_reopens_when_seen_again(client):
    await setup_assets(client)
    ev = phishing_event("meezan-verify.xyz")
    [res] = await ingest(client, ev)
    r = await client.patch(f"/v1/findings/{res['finding_id']}", json={"status": "resolved"})
    assert r.json()["status"] == "resolved"
    await ingest(client, ev)
    f = (await client.get(f"/v1/findings/{res['finding_id']}")).json()
    assert f["status"] == "new"


async def test_tenant_isolation(client, other_client):
    await setup_assets(client)
    [res] = await ingest(client, phishing_event("meezanbank-login.top"))
    fid = res["finding_id"]

    assert (await other_client.get(f"/v1/findings/{fid}")).status_code == 404
    assert (await other_client.get("/v1/findings")).json()["total"] == 0
    assert (await other_client.get("/v1/entities")).json()["total"] == 0
    assert (await other_client.get("/v1/assets")).json()["total"] == 0
    r = await other_client.patch(f"/v1/findings/{fid}", json={"status": "resolved"})
    assert r.status_code == 404


async def test_rbac(client, make_client):
    viewer = await make_client(Role.VIEWER, slug=client.slug)
    assert (await viewer.get("/v1/findings")).status_code == 200
    assert (await viewer.post("/v1/assets", json=BRAND_ASSETS[0])).status_code == 403
    assert (await viewer.post("/v1/events?mode=sync", json=[])).status_code == 403
    analyst = await make_client(Role.ANALYST, slug=client.slug)
    assert (await analyst.post("/v1/assets", json=BRAND_ASSETS[0])).status_code == 403
    assert (await analyst.post("/v1/events?mode=sync", json=[])).status_code == 202


async def test_findings_filters_and_sorting(client):
    await setup_assets(client)
    await ingest(
        client,
        phishing_event("meezanbank-portal.top"),
        {
            "source": "test",
            "module": "brand",
            "category": "lookalike-domain",
            "observables": [{"type": "domain-name", "value": "meezanbank.net"}],
            "signals": {"parked": True},
        },
    )
    page = (await client.get("/v1/findings")).json()
    scores = [f["risk_score"] for f in page["items"]]
    assert scores == sorted(scores, reverse=True)
    crit = (await client.get("/v1/findings?severity=critical")).json()
    assert all(f["severity"] == "critical" for f in crit["items"]) and crit["total"] >= 1
    assert (await client.get("/v1/findings?module=fraud")).json()["total"] == 0
    lookalike = (await client.get("/v1/findings?category=lookalike-domain")).json()
    assert lookalike["total"] == 1
    assert [f["category"] for f in lookalike["items"]] == ["lookalike-domain"]


async def test_cases(client):
    await setup_assets(client)
    a, b = await ingest(client, phishing_event("meezan-a.top"), phishing_event("meezan-b.top"))
    r = await client.post(
        "/v1/cases",
        json={
            "title": "Campaign X",
            "severity": "high",
            "finding_ids": [a["finding_id"], b["finding_id"]],
        },
    )
    assert r.status_code == 201
    case_id = r.json()["id"]
    linked = (await client.get(f"/v1/cases/{case_id}/findings")).json()
    assert {f["id"] for f in linked} == {a["finding_id"], b["finding_id"]}
    r = await client.patch(f"/v1/cases/{case_id}", json={"status": "closed"})
    assert r.json()["status"] == "closed"


async def test_graph_links_sites_sharing_infrastructure(client):
    await setup_assets(client)
    shared_ip = "198.51.100.77"
    events = [
        phishing_event(d, shared_ip)
        for d in ("meezan-one.top", "meezan-two.top", "meezan-three.top")
    ]
    for ev in events:  # strong pivot: same IP
        ev["relations"] = [{"source": 0, "target": 1, "type": "x-koopa-hosted-on", "weight": 0.9}]
    await ingest(client, *events)
    clusters = (await client.get("/v1/graph/clusters?min_size=3")).json()["clusters"]
    biggest = clusters[0]
    values = {e["value"] for e in biggest["entities"]}
    assert shared_ip in values and "meezan-two.top" in values

    ents = (await client.get("/v1/entities?type=ipv4-addr&q=198.51.100.77")).json()["items"]
    ip_id = ents[0]["id"]
    sub = (await client.get(f"/v1/graph/expand/{ip_id}?depth=2")).json()
    assert len(sub["nodes"]) >= 7  # ip + 3 urls + 3 domains

    one = (await client.get("/v1/entities?type=domain-name&q=meezan-one")).json()["items"][0]
    three = (await client.get("/v1/entities?type=domain-name&q=meezan-three")).json()["items"][0]
    path = (await client.get(f"/v1/graph/path?source={one['id']}&target={three['id']}")).json()
    assert path["path"][0]["value"] == "meezan-one.top"
    assert shared_ip in [p["value"] for p in path["path"]]


async def test_async_ingest_through_worker(client):
    from koopa.bus import get_redis
    from koopa.config import get_settings
    from koopa.worker import ensure_group, handle

    await setup_assets(client)
    r = await client.post("/v1/events", json=[phishing_event("meezan-async.top")])
    assert r.status_code == 202 and r.json()["queued"] == 1

    redis = get_redis()
    s = get_settings()
    await ensure_group(redis)
    resp = await redis.xreadgroup(s.worker_group, "test", {s.raw_stream: ">"}, count=100)
    mine = [(i, f) for i, f in resp[0][1] if f["tenant_id"] == str(client.tenant_id)]
    assert len(mine) == 1
    await handle(mine[0][1], redis)
    page = (await client.get("/v1/findings?q=meezan-async")).json()
    assert page["total"] == 1
    out = await redis.xrange(s.findings_stream)
    assert any(f["tenant_id"] == str(client.tenant_id) for _, f in out)


async def test_asset_hint_and_identity_module(client):
    r = await client.post(
        "/v1/assets", json={"type": "person", "value": "Irfan Siddiqui", "criticality": 5}
    )
    person_id = r.json()["id"]
    [res] = await ingest(
        client,
        {
            "source": "test",
            "module": "identity",
            "category": "infostealer-infection",
            "observables": [{"type": "email-addr", "value": "irfan@gmail.com"}],
            "signals": {"session_cookies": True},
            "asset_id": person_id,
        },
    )
    assert res["accepted"] and res["severity"] in ("high", "critical")
    f = (await client.get(f"/v1/findings/{res['finding_id']}")).json()
    assert f["asset_id"] == person_id and f["module"] == "identity"


async def test_invalid_primary_observable(client):
    await setup_assets(client)
    [res] = await ingest(
        client,
        {
            "source": "t",
            "module": "brand",
            "category": "phishing-site",
            "observables": [{"type": "domain-name", "value": "not valid"}],
        },
    )
    assert not res["accepted"] and "invalid" in res["reason"]


async def test_unknown_ids(client):
    rid = uuid.uuid4()
    assert (await client.get(f"/v1/findings/{rid}")).status_code == 404
    assert (await client.get(f"/v1/entities/{rid}")).status_code == 404
    assert (await client.delete(f"/v1/assets/{rid}")).status_code == 404

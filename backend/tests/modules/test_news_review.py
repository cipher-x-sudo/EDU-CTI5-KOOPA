"""exposure.news-review: the AI reads each news mention; unrelated ones close as false positives."""

from koopa.collectors import CollectorContext
from koopa.core.models import Finding
from koopa.db import tenant_session
from koopa.modules.analyst.llm import FakeProvider
from koopa.modules.darkweb.lacus import Capture
from koopa.modules.exposure import newsreview
from koopa.modules.exposure.collectors import NewsReviewCollector
from koopa.scheduler.service import tenant_assets_snapshot

BRAND = {
    "type": "brand",
    "value": "Bank of America",
    "attributes": {"aliases": ["BoA"], "sectors": ["banking"], "country": "US"},
}


def _verdict(**kw):
    return {
        "about_brand": True,
        "kind": "scam_or_fraud_warning",
        "risk": "high",
        "confidence": 0.9,
        "summary": "Scammers impersonate Bank of America by text.",
        "reasons": ["names the bank", "describes smishing"],
        **kw,
    }


class FakeLacus:
    def __init__(self, fail=False):
        self.fail, self.seen = fail, []

    async def capture(self, url):
        self.seen.append(url)
        if self.fail:
            raise RuntimeError("capture timed out")
        return Capture(
            png=b"\x89PNGfake",
            html="<title>BoA warns of texts</title><p>Bank of America customers...</p>",
            final_url="https://publisher.example/boa-texts",
        )


def test_not_about_brand_is_always_none():
    out = newsreview.normalize(_verdict(about_brand=False, kind="unrelated", risk="medium"))
    assert out["risk"] == "none" and out["about_brand"] is False
    assert newsreview.normalize(_verdict(risk="bogus"))["risk"] == "low"


async def _news(client, title, url):
    event = {
        "source": "exposure.news",
        "module": "brand",
        "category": "news-mention",
        "title": f"News mention: {title}",
        "description": title,
        "observables": [{"type": "url", "value": url}],
        "evidence": {"url": url, "query": "BoA", "source": "Example"},
    }
    [res] = (await client.post("/v1/events?mode=sync", json=[event])).json()
    return res["finding_id"]


async def _ctx(client):
    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    return CollectorContext(tenant_id=client.tenant_id, assets=assets, config={})


async def test_review_rates_article_and_closes_unrelated(client):
    assert (await client.post("/v1/assets", json=BRAND)).status_code == 201
    scam = await _news(client, "BoA warns of texts", "https://news.example/1")
    vista = await _news(client, "Boa Vista airport departures", "https://news.example/2")
    lacus = FakeLacus()

    def answer(req):  # judge by headline, whatever order the findings come in
        unrelated = "Boa Vista" in req.messages[0]["content"][0]["text"]
        v = _verdict(about_brand=False, kind="unrelated", risk="low") if unrelated else _verdict()
        return FakeProvider.json(v)

    provider = FakeProvider([answer, answer])
    col = NewsReviewCollector(client=lacus, provider=provider)
    assert [e async for e in col.run(await _ctx(client))] == []
    assert sorted(lacus.seen) == ["https://news.example/1", "https://news.example/2"]
    assert col.stats["reviewed"] == 2 and col.stats["closed"] == 1

    async with tenant_session(client.tenant_id) as s:
        by_url = {}
        for fid in (scam, vista):
            f = await s.get(Finding, fid)
            by_url[f.evidence["url"]] = f
    hit, miss = by_url["https://news.example/1"], by_url["https://news.example/2"]
    assert hit.evidence["inspection"]["screenshot"].startswith("data:image/png;base64,")
    assert hit.evidence["inspection"]["final_url"] == "https://publisher.example/boa-texts"
    assert (hit.risk_score, hit.status) == (70, "new")
    assert (miss.risk_score, miss.status) == (5, "false_positive")

    # Reviewed once: a second run has nothing to do.
    col2 = NewsReviewCollector(client=FakeLacus(), provider=FakeProvider())
    _ = [e async for e in col2.run(await _ctx(client))]
    assert col2.stats["reviewed"] == 0


async def test_review_falls_back_to_headline_when_page_fails(client):
    assert (await client.post("/v1/assets", json=BRAND)).status_code == 201
    fid = await _news(client, "BoA warns of texts", "https://news.example/3")
    col = NewsReviewCollector(
        client=FakeLacus(fail=True), provider=FakeProvider([FakeProvider.json(_verdict())])
    )
    _ = [e async for e in col.run(await _ctx(client))]
    async with tenant_session(client.tenant_id) as s:
        ins = (await s.get(Finding, fid)).evidence["inspection"]
    assert ins["status"] == "unreachable" and ins["ai"]["risk"] == "high"
    assert "screenshot" not in ins


async def test_new_news_finding_requests_review_at_once(client):
    from sqlalchemy import select

    from koopa.core.models import CollectorSchedule
    from koopa.scheduler.service import ensure_schedules

    assert (await client.post("/v1/assets", json=BRAND)).status_code == 201
    async with tenant_session(client.tenant_id) as s:
        await ensure_schedules(s, client.tenant_id)
        await s.commit()
    await _news(client, "BoA warns of texts", "https://news.example/9")
    async with tenant_session(client.tenant_id) as s:
        rows = {
            r.collector_name: r.run_requested
            for r in (await s.execute(select(CollectorSchedule))).scalars()
        }
    assert rows["exposure.news-review"] is True
    assert rows["triage.inspect"] is False  # only this finding's reviewer

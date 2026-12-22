"""OnionSearch collector: CSV parsing, brand queries, Tor/binary readiness."""

import uuid

import pytest
from sqlalchemy import select

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed
from koopa.collectors.readiness import collector_need
from koopa.core.models.enums import EntityType
from koopa.db import tenant_session
from koopa.modules.darkweb.collectors import OnionSearchCollector
from koopa.modules.darkweb.models import DarkwebMention
from koopa.modules.darkweb.onionsearch import OnionHit, parse_onionsearch_csv
from koopa.scheduler.service import tenant_assets_snapshot

BRAND_ID = str(uuid.uuid4())
ASSETS = [
    {
        "id": BRAND_ID,
        "type": "brand",
        "value": "JazzCash",
        "attributes": {"aliases": ["Jazz Cash"]},
        "criticality": 5,
    }
]


def test_parse_onionsearch_csv_skips_header_and_bad_rows():
    text = (
        "engine,link,domain\n"
        "ahmia,http://abc123.onion/post,abc123.onion\n"
        "notalink,example\n"
        "darksearchio,https://x.onion/,x.onion\n"
    )
    rows = parse_onionsearch_csv(text)
    assert [(r.engine, r.link, r.domain) for r in rows] == [
        ("ahmia", "http://abc123.onion/post", "abc123.onion"),
        ("darksearchio", "https://x.onion/", "x.onion"),
    ]


class FakeRunner:
    def __init__(self, hits=None, error=None):
        self.hits = hits or []
        self.error = error
        self.queries = []

    async def search(self, query):
        self.queries.append(query)
        if self.error:
            raise self.error
        return self.hits


async def test_collector_emits_darkweb_chatter_and_keeps_mention(client):
    r = await client.post(
        "/v1/assets",
        json={"type": "brand", "value": "JazzCash", "attributes": {"aliases": ["Jazz Cash"]}},
    )
    brand_id = r.json()["id"]
    async with tenant_session(client.tenant_id) as s:
        assets = await tenant_assets_snapshot(s)
    runner = FakeRunner([OnionHit("ahmia", "http://abc.onion/post", "abc.onion")])
    col = OnionSearchCollector(runner)
    ctx = CollectorContext(tenant_id=client.tenant_id, assets=assets, config={"fake": True})
    events = [e async for e in col.run(ctx)]
    assert runner.queries == ["JazzCash"]
    assert col.source_ok is True
    assert len(events) == 1
    e = events[0]
    assert e.category == "darkweb-chatter"
    assert e.observables[0].type == EntityType.URL
    assert e.observables[0].value == "http://abc.onion/post"
    assert str(e.asset_id) == brand_id
    assert "verify relevance" in e.description

    # The hit is kept as a mention; the same link again reuses it.
    again = [x async for x in OnionSearchCollector(runner).run(ctx)]
    assert again[0].evidence["mention_id"] == e.evidence["mention_id"]
    async with tenant_session(client.tenant_id) as s:
        [m] = (await s.execute(select(DarkwebMention))).scalars().all()
    assert (m.source, m.leak_url, str(m.matched_asset_id)) == (
        "onion-search",
        "http://abc.onion/post",
        brand_id,
    )


async def test_collector_requires_tor_without_fake():
    col = OnionSearchCollector(FakeRunner())
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(NotConfigured, match="KOOPA_DARKWEB_TOR_ENABLED"):
        async for _ in col.run(ctx):
            pass


async def test_collector_fails_when_runner_fails():
    col = OnionSearchCollector(FakeRunner(error=RuntimeError("no tor proxy")))
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS, config={"fake": True})
    with pytest.raises(SourceFailed, match="no tor proxy"):
        async for _ in col.run(ctx):
            pass
    assert col.source_ok is False


def test_readiness_tor_and_binary(monkeypatch, tmp_path):
    monkeypatch.delenv("KOOPA_DARKWEB_TOR_ENABLED", raising=False)
    need = collector_need("darkweb.onion-search")
    assert need is not None and need.code == "tor"
    monkeypatch.setenv("KOOPA_DARKWEB_TOR_ENABLED", "true")
    assert collector_need("darkweb.onion-search") is None  # built-in engines need only Tor
    cli = {"runner": "onionsearch", "onionsearch_path": str(tmp_path / "missing")}
    need = collector_need("darkweb.onion-search", config=cli)
    assert need is not None and need.code == "onionsearch"
    binary = tmp_path / "onionsearch"
    binary.write_text("", encoding="utf-8")
    cli["onionsearch_path"] = str(binary)
    assert collector_need("darkweb.onion-search", config=cli) is None


ONION_A = "http://" + "a" * 56 + ".onion/leak/jazz"
ONION_B = "http://" + "b" * 56 + ".onion/"
ENGINE = "http://" + "e" * 56 + ".onion/search?q={q}"


def test_relevant_links_keeps_only_links_near_the_query():
    from koopa.modules.darkweb.search_engines import relevant_links

    page = (
        f'<div><a href="{ONION_A}">JazzCash customer DB</a> 2M rows Pakistan</div>'
        + "x" * 2000
        + f'<aside><a href="{ONION_B}">Buy drugs</a></aside>'
        + f'<a href="{ENGINE.split("/search")[0]}/about">self</a>'
    )
    links = relevant_links(page, "jazzcash", exclude_host="e" * 56)
    assert [link for link, _ in links] == ["http://" + "a" * 56 + ".onion/leak/jazz"]
    assert "customer DB" in links[0][1]


async def test_multi_engine_search_merges_and_survives_dead_engines():
    import httpx

    from koopa.modules.darkweb.search_engines import MultiEngineSearch

    def tor(request):
        if request.url.host.startswith("e"):
            return httpx.Response(200, text=f'<a href="{ONION_A}">jazzcash dump</a>')
        raise httpx.ConnectError("Host unreachable")

    def web(request):
        if request.url.path == "/":
            return httpx.Response(200, text='<input name="abc123" value="tok456">')
        assert request.url.params["abc123"] == "tok456"
        page = f'<a href="/search/redirect?redirect_url={ONION_B}">JazzCash leak</a>'
        return httpx.Response(200, text=page)

    search = MultiEngineSearch(
        proxy="socks5h://tor:9050",
        engines={"live": ENGINE, "dead": "http://" + "d" * 56 + ".onion/?q={q}"},
        client=httpx.AsyncClient(transport=httpx.MockTransport(tor)),
        clearnet=httpx.AsyncClient(transport=httpx.MockTransport(web)),
    )
    hits = await search.search("jazzcash")
    assert {h.engine for h in hits} == {"live", "ahmia"}
    assert search.last.per_engine["dead"].startswith("error")


def test_multi_word_query_needs_the_phrase():
    from koopa.modules.darkweb.search_engines import relevant_links

    noise = f'<a href="{ONION_A}">Smooth jazz radio</a> pay in cash only'
    real = f'<a href="{ONION_B}">Jazz-Cash accounts for sale</a>'
    assert relevant_links(noise, "jazz cash") == []
    assert [link for link, _ in relevant_links(real, "jazz cash")] == [ONION_B.rstrip("/")]
    assert relevant_links(real, "jazzcash") == []  # one word needs that word


def test_engine_query_echo_does_not_count():
    from koopa.modules.darkweb.search_engines import relevant_links

    page = (
        '<title>Jazz Cash - Search</title><input value="Jazz Cash">'
        "Searching index for <b>Jazz Cash</b> returned 2 results"
        f'<a href="{ONION_A}">Darknet debate</a>'
    )
    assert relevant_links(page, "jazz cash") == []


def test_short_terms_need_whole_words_and_abuse_links_are_dropped():
    from koopa.modules.darkweb.search_engines import relevant_links

    inside_id = "http://" + "a" * 20 + "hbl" + "a" * 33 + ".onion/"
    assert relevant_links(f'<a href="{inside_id}">forum</a>', "hbl") == []
    bad = f'<a href="{ONION_A}">HBL</a> pretty lolitas board'
    assert relevant_links(bad, "hbl") == []
    good = f'<a href="{ONION_B}">HBL bank logins for sale</a>'
    assert len(relevant_links(good, "hbl")) == 1


def test_per_result_echoes_are_ignored():
    from koopa.modules.darkweb.search_engines import relevant_links

    torch = f'<a href="{ONION_A}">{ONION_A}</a> matching: hbl Size: 17K'
    onionland = f'Searches related to jazz cash <a href="{ONION_B}">TorMart</a> Ad'
    assert relevant_links(torch, "hbl") == []
    assert relevant_links(onionland, "jazz cash") == []

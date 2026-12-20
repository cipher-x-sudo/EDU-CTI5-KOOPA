"""OnionSearch collector: CSV parsing, brand queries, Tor/binary readiness."""

import uuid

import pytest

from koopa.collectors import CollectorContext, NotConfigured, SourceFailed
from koopa.collectors.readiness import collector_need
from koopa.core.models.enums import EntityType
from koopa.modules.darkweb.collectors import OnionSearchCollector
from koopa.modules.darkweb.onionsearch import OnionHit, parse_onionsearch_csv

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


async def test_collector_emits_darkweb_chatter():
    runner = FakeRunner([OnionHit("ahmia", "http://abc.onion/post", "abc.onion")])
    col = OnionSearchCollector(runner)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS, config={"fake": True})
    events = [e async for e in col.run(ctx)]
    assert runner.queries == ["JazzCash"]
    assert col.source_ok is True
    assert len(events) == 1
    e = events[0]
    assert e.category == "darkweb-chatter"
    assert e.observables[0].type == EntityType.URL
    assert e.observables[0].value == "http://abc.onion/post"
    assert str(e.asset_id) == BRAND_ID
    assert "verify relevance" in e.description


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
    need = collector_need(
        "darkweb.onion-search", config={"onionsearch_path": str(tmp_path / "missing")}
    )
    assert need is not None and need.code == "onionsearch"
    binary = tmp_path / "onionsearch"
    binary.write_text("", encoding="utf-8")
    assert collector_need("darkweb.onion-search", config={"onionsearch_path": str(binary)}) is None

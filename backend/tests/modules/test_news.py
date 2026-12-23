"""Brand news collector: RSS parsing (feedparser) + event emission."""

import uuid

import pytest

from koopa.collectors import CollectorContext, SourceFailed
from koopa.core.models.enums import EntityType
from koopa.modules.exposure.collectors import NewsCollector
from koopa.modules.exposure.news import NewsItem, google_news_url, parse_news_feed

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

RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Google News</title>
<item>
  <title>JazzCash warns customers about fake phishing app</title>
  <link>https://news.example/a</link>
  <pubDate>Fri, 18 Dec 2026 08:00:00 GMT</pubDate>
  <source url="https://example.com">Example News</source>
  <description>Scammers are using a fake JazzCash app to steal OTP codes.</description>
</item>
<item>
  <title>Unrelated cricket update</title>
  <link>https://news.example/b</link>
  <description>No brand here.</description>
</item>
</channel></rss>"""


def test_parse_news_feed():
    items = parse_news_feed(RSS)
    assert len(items) == 2
    first = items[0]
    assert first.title.startswith("JazzCash warns")
    assert first.link == "https://news.example/a"
    assert first.source == "Example News"
    assert first.published is not None and first.published.year == 2026
    assert "phishing" in first.risk_keywords and "fake" in first.risk_keywords
    assert items[1].risk_keywords == []


def test_google_news_url_quotes_term():
    url = google_news_url("Jazz Cash")
    assert "news.google.com/rss/search" in url
    assert "Jazz+Cash" in url or "Jazz%20Cash" in url or "%22Jazz" in url


class FakeFetcher:
    def __init__(self, items=None, error=None):
        self.items = items or []
        self.error = error
        self.urls = []

    async def fetch(self, url):
        self.urls.append(url)
        return self.items


async def test_collector_emits_matching_news_only():
    fetcher = FakeFetcher(
        [
            NewsItem(
                title="JazzCash warns customers about fake phishing app",
                link="https://news.example/a",
                summary="Scammers use a fake app.",
                source="Example News",
                risk_keywords=["fake", "phishing"],
            ),
            NewsItem(title="Unrelated cricket update", link="https://news.example/b"),
        ]
    )
    col = NewsCollector(fetcher)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert col.source_ok is True
    assert len(fetcher.urls) == 1 and "news.google.com" in fetcher.urls[0]
    assert len(events) == 1
    e = events[0]
    assert e.category == "news-mention"
    assert e.observables[0].type == EntityType.URL
    assert e.observables[0].value == "https://news.example/a"
    assert str(e.asset_id) == BRAND_ID
    assert e.evidence["risk_keywords"] == ["fake", "phishing"]


async def test_short_alias_needs_brand_context():
    """'BoA' alone matched Boa Vista airports and BOA bike shoes for Bank of America."""
    boa = [
        {
            "id": BRAND_ID,
            "type": "brand",
            "value": "Bank of America",
            "attributes": {"aliases": ["BoA"], "sectors": ["banking"], "keywords": ["Merrill"]},
        }
    ]
    fetcher = FakeFetcher(
        [
            NewsItem(title="Boa Vista Rabil (BVC) live departures", link="https://n.example/1"),
            NewsItem(title="Specialized recon 3.0 dual boa eu 42", link="https://n.example/2"),
            NewsItem(title="BoA bank warns of phishing texts", link="https://n.example/3"),
            NewsItem(title="Bank of America earnings beat", link="https://n.example/4"),
            NewsItem(title="Besiktas BOA vs Elitzur Ramle", link="https://n.example/5"),
            NewsItem(title="Fed caps BoA surcharge", link="https://n.example/6"),
        ]
    )
    col = NewsCollector(fetcher)
    events = [e async for e in col.run(CollectorContext(tenant_id=uuid.uuid4(), assets=boa))]
    assert sorted(e.evidence["url"] for e in events) == [
        "https://n.example/3",
        "https://n.example/4",
        "https://n.example/6",
    ]


async def test_collector_fails_when_feed_fails():
    col = NewsCollector(FakeFetcher(error="HTTP 503"))
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(SourceFailed, match="HTTP 503"):
        async for _ in col.run(ctx):
            pass
    assert col.source_ok is False


def test_short_alias_hit():
    from koopa.modules.exposure.collectors import short_alias_hit

    ctx = ["bank", "bank of america"]
    assert short_alias_hit("JPMorgan, BofA to help finance chip project", "BofA", ctx)
    assert not short_alias_hit("NASCAR driver Chase Elliott warned", "Chase", ctx)
    assert short_alias_hit("Chase bank outage hits app", "Chase", ctx)
    assert not short_alias_hit("Boa Vista airport departures", "BoA", ctx)

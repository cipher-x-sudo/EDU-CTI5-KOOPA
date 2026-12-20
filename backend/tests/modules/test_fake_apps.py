"""Fake app collector: Google Play result parsing, brand matching, official exclusion."""

import uuid

import pytest

from koopa.collectors import CollectorContext, SourceFailed
from koopa.core.models.enums import EntityType
from koopa.modules.exposure.apps import AppHit, match_app_text, parse_play_results
from koopa.modules.exposure.collectors import FakeAppsCollector

BRAND_ID = str(uuid.uuid4())
ASSETS = [
    {
        "id": BRAND_ID,
        "type": "brand",
        "value": "JazzCash",
        "attributes": {"aliases": ["Jazz Cash"]},
        "criticality": 5,
    },
    {
        "id": str(uuid.uuid4()),
        "type": "mobile_app",
        "value": "com.techlogix.mobilinkcustomer",
        "criticality": 5,
    },
]


def test_match_app_text():
    assert match_app_text("JazzCash - Your Mobile Account", "JazzCash")
    assert match_app_text("JazzCash", "Jazz Cash")
    assert not match_app_text("SadaPay: Money made simple", "JazzCash")
    assert match_app_text("HBL Mobile", "HBL")
    assert not match_app_text("Public App", "UBL")


def test_parse_play_results():
    rows = parse_play_results(
        [
            {
                "appId": "com.example.app",
                "title": "JazzCash Clone",
                "developer": "Unknown Dev",
                "score": 4.1,
                "installs": "1,000+",
            },
            {"appId": "", "title": "bad"},
            "junk",
        ]
    )
    assert rows == [
        AppHit(
            app_id="com.example.app",
            title="JazzCash Clone",
            developer="Unknown Dev",
            score=4.1,
            installs="1,000+",
        )
    ]


class FakeStore:
    def __init__(self, hits=None, error=None):
        self.hits = hits or []
        self.error = error
        self.terms = []

    def search(self, term, *, limit=20):
        self.terms.append((term, limit))
        if self.error:
            raise self.error
        return self.hits


async def test_collector_emits_lookalike_and_skips_official():
    store = FakeStore(
        [
            AppHit(
                app_id="com.techlogix.mobilinkcustomer",
                title="JazzCash - Your Mobile Account",
                developer="JazzCash",
            ),
            AppHit(app_id="com.evil.clone", title="JazzCash Clone", developer="Unknown"),
            AppHit(app_id="com.brand.dev", title="JazzCash Plus", developer="JazzCash"),
            AppHit(app_id="com.sadapay.app", title="SadaPay", developer="SadaPay"),
        ]
    )
    col = FakeAppsCollector(store)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert col.source_ok is True
    assert [t for t, _ in store.terms] == ["JazzCash", "Jazz Cash"]
    by_id = {e.observables[0].value: e for e in events}
    assert set(by_id) == {"com.evil.clone", "com.brand.dev"}
    e = by_id["com.evil.clone"]
    assert e.category == "fake-app"
    assert e.observables[0].type == EntityType.MOBILE_APP
    assert str(e.asset_id) == BRAND_ID
    assert e.evidence["store"] == "google_play"
    assert e.evidence["developer_matches_brand"] is False
    assert e.confidence == 0.7
    assert e.title.startswith("Brand-named app: ")
    assert "verify ownership" in e.description
    # developer name carries the brand -> weaker evidence
    assert by_id["com.brand.dev"].confidence == 0.45


async def test_collector_fails_when_search_fails():
    col = FakeAppsCollector(FakeStore(error=RuntimeError("play HTTP 500")))
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(SourceFailed, match="play HTTP 500"):
        async for _ in col.run(ctx):
            pass
    assert col.source_ok is False

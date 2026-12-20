"""Community phishing feeds + brand matching for exposure.phish-feeds."""

import uuid

import pytest

from koopa.collectors import CollectorContext, SourceFailed
from koopa.modules.exposure import phish_feeds as pf
from koopa.modules.exposure.phish_feeds import match_url_to_brands

ASSETS = [
    {
        "id": str(uuid.uuid4()),
        "type": "brand",
        "value": "JazzCash",
        "attributes": {"aliases": ["Jazz Cash"]},
        "criticality": 5,
    },
    {
        "id": str(uuid.uuid4()),
        "type": "domain",
        "value": "jazzcash.com.pk",
        "attributes": {},
        "criticality": 5,
    },
]


def test_match_url_to_brands_jazzcash():
    terms = ["JazzCash", "jazzcash"]
    assert match_url_to_brands("https://jazzcash-login.top/signin", terms)
    assert match_url_to_brands("http://secure-jazzcash.xyz/pay", terms)
    assert not match_url_to_brands("https://example.com/login", terms)


def test_match_combosquat_host():
    terms = ["HBL", "hbl"]
    assert match_url_to_brands("https://hbl-secure.online/", terms)
    assert match_url_to_brands("https://hbldj.com/", terms)
    assert match_url_to_brands("https://hb1-login.com/", terms)
    assert not match_url_to_brands("https://hbiscsteel.com/", terms)


def test_match_ignores_query_noise_and_word_interiors():
    terms = ["HBL", "hbl"]
    assert not match_url_to_brands("https://ahblackstone.com/", terms)
    assert not match_url_to_brands("https://batchblockdag.xyz/", terms)
    assert not match_url_to_brands("https://example.com/login?next=hbl", terms)
    assert not match_url_to_brands("https://doubleclick.net/", ["UBL", "ubl"])
    assert not match_url_to_brands("https://example.com/public", ["UBL", "ubl"])


async def test_collect_new_feeds_domains_and_urls(monkeypatch):
    async def openphish(**_: object) -> tuple[list[str], str | None]:
        return ["https://jazzcash-login.top/signin"], None

    async def destroylist(**_: object) -> tuple[list[str], str | None]:
        return ["jazzcash-login.top", "jazzcash-verify.xyz", "example.com"], None

    async def links(**_: object) -> tuple[list[str], str | None]:
        return ["https://jazzcash-app.live/pay"], None

    async def domains(**_: object) -> tuple[list[str], str | None]:
        return ["jazzcash-help.top"], None

    monkeypatch.setattr(pf, "fetch_openphish", openphish)
    monkeypatch.setattr(pf, "fetch_destroylist", destroylist)
    monkeypatch.setattr(pf, "fetch_phishing_database_links", links)
    monkeypatch.setattr(pf, "fetch_phishing_database_domains", domains)

    hits, notes = await pf.collect_phish_hits(ASSETS)
    found = {(h.source, h.kind, h.entry) for h in hits}
    assert ("openphish", "url", "https://jazzcash-login.top/signin") in found
    assert ("destroylist", "domain", "jazzcash-verify.xyz") in found
    assert ("phishing-database", "url", "https://jazzcash-app.live/pay") in found
    assert ("phishing-database", "domain", "jazzcash-help.top") in found
    # same host from two feeds is reported once
    assert sum(1 for h in hits if h.host == "jazzcash-login.top") == 1
    assert any(n.startswith("destroylist: 3 domains") for n in notes)
    assert any(n.startswith("phishing-database: 1 urls, 1 domains") for n in notes)


async def test_collect_partial_failure_keeps_working_feed(monkeypatch):
    async def openphish(**_: object) -> tuple[list[str], str | None]:
        return [], "openphish HTTP 503"

    async def destroylist(**_: object) -> tuple[list[str], str | None]:
        return ["jazzcash-login.top"], None

    async def links(**_: object) -> tuple[list[str], str | None]:
        return [], "phishing-database-links HTTP 502"

    async def domains(**_: object) -> tuple[list[str], str | None]:
        return ["jazzcash-help.top"], None

    monkeypatch.setattr(pf, "fetch_openphish", openphish)
    monkeypatch.setattr(pf, "fetch_destroylist", destroylist)
    monkeypatch.setattr(pf, "fetch_phishing_database_links", links)
    monkeypatch.setattr(pf, "fetch_phishing_database_domains", domains)

    hits, notes = await pf.collect_phish_hits(ASSETS)
    assert {h.entry for h in hits} == {"jazzcash-login.top", "jazzcash-help.top"}
    assert "openphish HTTP 503" in notes
    assert "phishing-database-links HTTP 502" in notes


async def test_collect_drops_owned_domains_and_respects_feed_selection(monkeypatch):
    called: list[str] = []

    async def openphish(**_: object) -> tuple[list[str], str | None]:
        called.append("openphish")
        return [], None

    async def destroylist(**_: object) -> tuple[list[str], str | None]:
        called.append("destroylist")
        return ["jazzcash.com.pk", "login.jazzcash.com.pk", "jazzcash-login.top"], None

    async def links(**_: object) -> tuple[list[str], str | None]:
        called.append("links")
        return [], None

    async def domains(**_: object) -> tuple[list[str], str | None]:
        called.append("domains")
        return [], None

    monkeypatch.setattr(pf, "fetch_openphish", openphish)
    monkeypatch.setattr(pf, "fetch_destroylist", destroylist)
    monkeypatch.setattr(pf, "fetch_phishing_database_links", links)
    monkeypatch.setattr(pf, "fetch_phishing_database_domains", domains)

    hits, _ = await pf.collect_phish_hits(ASSETS, config={"phish_feeds": ["destroylist"]})
    assert [h.entry for h in hits] == ["jazzcash-login.top"]
    assert called == ["destroylist"]


async def test_collector_emits_domain_event(monkeypatch):
    from koopa.modules.exposure.collectors import PhishFeedsCollector

    async def fake_collect(*_a: object, **_k: object):
        return (
            [
                pf.PhishHit(
                    entry="jazzcash-login.top",
                    host="jazzcash-login.top",
                    source="destroylist",
                    matched_terms=["JazzCash"],
                    kind="domain",
                )
            ],
            ["destroylist: 1 domains"],
        )

    monkeypatch.setattr(pf, "collect_phish_hits", fake_collect)
    col = PhishFeedsCollector()
    events = [e async for e in col.run(CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS))]
    assert col.source_ok is True
    assert len(events) == 1
    assert events[0].category == "phishing-url"
    assert events[0].observables[0].type.value == "domain-name"
    assert events[0].evidence["feed"] == "destroylist"


async def test_collector_fails_when_all_feeds_fail(monkeypatch):
    from koopa.modules.exposure.collectors import PhishFeedsCollector

    async def fake_collect(*_a: object, **_k: object):
        return [], ["openphish HTTP 503", "destroylist HTTP 503", "urlhaus: skipped"]

    monkeypatch.setattr(pf, "collect_phish_hits", fake_collect)
    col = PhishFeedsCollector()
    with pytest.raises(SourceFailed, match="openphish HTTP 503"):
        async for _ in col.run(CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)):
            pass
    assert col.source_ok is False

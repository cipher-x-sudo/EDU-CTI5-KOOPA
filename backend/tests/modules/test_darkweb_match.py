"""Dark-web matching precision: domain / brand / alias / near-misses."""

import json
import uuid
from pathlib import Path

from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.modules.darkweb.feed import parse_victim_record
from koopa.modules.darkweb.match import match_victim

HBL_SEARCH_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "live"
    / "darkweb.ransomware-feed"
    / "searchvictims_HBL.json"
)


def _matcher() -> AssetMatcher:
    return AssetMatcher(
        [
            AssetRef(uuid.uuid4(), "brand", "HBL", 5, {"aliases": ["Habib Bank"]}),
            AssetRef(uuid.uuid4(), "domain", "hbl.com", 5, {}),
            AssetRef(uuid.uuid4(), "domain", "hblibank.com.pk", 5, {}),
            AssetRef(uuid.uuid4(), "brand", "Demo Bank", 5, {"aliases": ["DemoBank"]}),
            AssetRef(uuid.uuid4(), "domain", "demobank.com.pk", 5, {}),
            AssetRef(
                uuid.uuid4(),
                "vendor",
                "Demo Payments Ltd",
                4,
                {"domains": ["demopayments.example.invalid"]},
            ),
            AssetRef(
                uuid.uuid4(),
                "vendor",
                "Demo Cloud Hosting",
                5,
                {"domains": ["democloud.example.invalid"], "critical": True},
            ),
            AssetRef(
                uuid.uuid4(),
                "vendor",
                "Demo Card Services",
                3,
                {"domains": ["democards.example.invalid"]},
            ),
            AssetRef(
                uuid.uuid4(),
                "vendor",
                "Acme Payments",
                3,
                {"domains": ["acmepay.com"]},
            ),
        ]
    )


def test_domain_match_is_strongest():
    m = match_victim(_matcher(), victim_name="Anything", victim_domain="www.hbl.com")
    assert m is not None
    assert m.kind == "domain"
    assert m.confidence >= 0.95


def test_hbl_does_not_match_hblx():
    assert match_victim(_matcher(), victim_name="HBLX Logistics", victim_domain=None) is None


def test_habib_bank_vs_habib_metro():
    assert match_victim(_matcher(), victim_name="Habib Metro", min_confidence=0.6) is None
    m = match_victim(_matcher(), victim_name="Habib Bank Limited", min_confidence=0.6)
    assert m is not None
    assert m.kind in ("exact-name", "alias")
    assert m.confidence >= 0.6


def test_demo_bank_vs_demobanking_solutions():
    assert match_victim(_matcher(), victim_name="DemoBanking Solutions", min_confidence=0.6) is None
    m = match_victim(_matcher(), victim_name="Demo Bank", min_confidence=0.6)
    assert m is not None
    assert m.confidence >= 0.8


def test_vendor_domain_is_vendor_breach():
    m = match_victim(
        _matcher(),
        victim_name="Demo Payments Ltd",
        victim_domain="demopayments.example.invalid",
    )
    assert m is not None
    assert m.is_vendor
    assert m.category_hint == "vendor-breach"
    assert m.confidence >= 0.95


def test_critical_and_noncritical_vendors():
    cloud = match_victim(
        _matcher(),
        victim_name="Demo Cloud Hosting",
        victim_domain="democloud.example.invalid",
    )
    assert cloud is not None
    assert cloud.is_vendor
    assert cloud.asset.criticality >= 5
    assert cloud.category_hint == "vendor-breach"

    cards = match_victim(
        _matcher(),
        victim_name="Demo Card Services",
        victim_domain="democards.example.invalid",
    )
    assert cards is not None
    assert cards.is_vendor
    assert cards.asset.criticality < 5
    assert cards.category_hint == "vendor-breach"


def test_alias_at_min_confidence_is_kept():
    # DemoBank alias → 0.60; at min_confidence=0.6 this is kept (suspicious tier)
    m = match_victim(_matcher(), victim_name="DemoBank Limited notice", min_confidence=0.6)
    assert m is not None
    assert m.kind == "alias"
    assert m.confidence >= 0.6


def test_below_min_confidence_dropped():
    # Fuzzy-only without domain corroboration never reaches 0.6
    assert match_victim(_matcher(), victim_name="Demoo Bankk", min_confidence=0.6) is None


def test_hbl_searchvictims_real_hits_rejected():
    """Four public ransomware.live HBL search hits must not match Habib Bank assets."""
    raw = json.loads(HBL_SEARCH_FIXTURE.read_text(encoding="utf-8"))
    assert len(raw) == 4
    matcher = _matcher()
    domains = {row["domain"] for row in raw}
    assert domains == {
        "wshblaw.com",
        "hblcpa.com",
        "raumberg-gumpenstein.at",
        "mandnmanagement.com",
    }
    for row in raw:
        rec = parse_victim_record(row, source="ransomware.live", snippet_max=500)
        assert (
            match_victim(
                matcher,
                victim_name=rec.victim,
                victim_domain=rec.domain,
                victim_country=rec.country or None,
                victim_activity=rec.activity or None,
                min_confidence=0.6,
            )
            is None
        ), f"false positive: {rec.victim} / {rec.domain}"


def test_hbl_victim_domain_is_strong_match():
    m = match_victim(
        _matcher(),
        victim_name="Anything",
        victim_domain="hbl.com",
        min_confidence=0.6,
    )
    assert m is not None
    assert m.kind == "domain"
    assert m.confidence >= 0.95


def test_hbl_cpa_name_alone_still_rejected_without_domain():
    # Acronym without exact-case / corroboration stays ≤ 0.5
    assert match_victim(_matcher(), victim_name="Hbl Cpas, P.C.", victim_domain=None) is None


def test_acronym_with_country_hint_allowed():
    matcher = AssetMatcher(
        [
            AssetRef(
                uuid.uuid4(),
                "brand",
                "HBL",
                5,
                {"aliases": ["Habib Bank"], "country": "PK", "sector": "banking"},
            ),
            AssetRef(uuid.uuid4(), "domain", "hbl.com", 5, {}),
        ]
    )
    m = match_victim(
        matcher,
        victim_name="HBL Karachi branch notice",
        victim_domain=None,
        victim_country="PK",
        victim_activity="Financial Services",
        min_confidence=0.6,
    )
    assert m is not None
    assert m.confidence >= 0.6

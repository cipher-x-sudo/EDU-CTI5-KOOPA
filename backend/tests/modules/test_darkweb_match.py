"""Dark-web matching precision: domain / brand / alias / near-misses."""

import uuid

from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.modules.darkweb.match import match_victim


def _matcher() -> AssetMatcher:
    return AssetMatcher(
        [
            AssetRef(uuid.uuid4(), "brand", "HBL", 5, {"aliases": ["Habib Bank"]}),
            AssetRef(uuid.uuid4(), "domain", "hbl.com", 5, {}),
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

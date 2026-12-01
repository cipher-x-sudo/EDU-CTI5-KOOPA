import uuid

import pytest

from koopa.core.models.enums import EntityType as T
from koopa.core.pipeline.matcher import AssetMatcher, AssetRef
from koopa.core.pipeline.normalize import normalize
from koopa.core.pipeline.textmatch import AhoCorasick, damerau_levenshtein, skeleton


def ref(type_, value, **attrs):
    return AssetRef(uuid.uuid4(), type_, value, 4, attrs)


@pytest.fixture(scope="module")
def matcher():
    return AssetMatcher(
        [
            ref("domain", "meezanbank.com"),
            ref("brand", "Meezan Bank", aliases=["Meezan"], keywords=["meezan app"]),
            ref("phone_number", "111-331-331"),
            ref("ip_range", "203.0.113.0/24"),
            ref("mobile_app", "com.meezan.app", signing_cert_sha256="aa" * 32),
            ref("social_account", "MeezanBank"),
            ref("vendor", "Acme Payments", domains=["acmepay.com"]),
            ref("person", "Irfan Siddiqui"),
        ]
    )


def m(matcher, type_, value, attrs=None):
    v, _, a = normalize(type_, value)
    return matcher.match(type_, v, {**a, **(attrs or {})})


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("meezanbank.com", "official"),
        ("portal.meezanbank.com", "official"),
        ("meezanbank.xyz", "tld-swap"),
        ("meezanbnak.com", "typosquat"),
        ("rneezanbank.com", "homoglyph"),
        ("meezanbank-login.top", "combosquat"),
        ("meezanbank.com.secure-verify.ru", "combosquat"),
        ("mееzanbank.com", "homoglyph"),  # Cyrillic е
    ],
)
def test_domain_kinds(matcher, value, kind):
    result = m(matcher, T.DOMAIN, value)
    assert result is not None and result.kind == kind


def test_unrelated_domain(matcher):
    assert m(matcher, T.DOMAIN, "google.com") is None
    assert m(matcher, T.DOMAIN, "amazon.com") is None


def test_url_keyword_on_ip_host(matcher):
    r = m(matcher, T.URL, "http://198.51.100.4/meezan/login.php")
    assert r.kind == "keyword"


def test_email(matcher):
    assert m(matcher, T.EMAIL, "staff@meezanbank.com").kind == "corporate-account"
    assert m(matcher, T.EMAIL, "ops@acmepay.com").kind == "vendor-account"
    assert m(matcher, T.EMAIL, "support@meezanbank-help.com").kind == "lookalike-email-domain"


def test_ip_and_phone(matcher):
    assert m(matcher, T.IPV4, "203.0.113.200").kind == "in-range"
    assert m(matcher, T.IPV4, "198.51.100.1") is None
    assert m(matcher, T.PHONE, "111-331-331").kind == "official-number"
    assert m(matcher, T.PHONE, "111-331-381").kind == "lookalike-number"


def test_apps(matcher):
    assert (
        m(matcher, T.MOBILE_APP, "com.meezan.app", {"signing_cert_sha256": "bb" * 32}).kind
        == "repackaged-app"
    )
    assert (
        m(matcher, T.MOBILE_APP, "com.meezan.app", {"signing_cert_sha256": "aa" * 32}).kind
        == "official"
    )
    assert m(matcher, T.MOBILE_APP, "com.meezan.apps").kind == "lookalike-app"


def test_social(matcher):
    assert m(matcher, T.SOCIAL_PROFILE, "@MeezanBank").kind == "official"
    assert m(matcher, T.SOCIAL_PROFILE, "meezan_bank_support").kind == "impersonation"


def test_keywords_need_word_boundaries_when_short():
    mt = AssetMatcher([ref("keyword", "hbl")])
    assert mt.match_text("new HBL phishing kit") is not None
    assert mt.match_text("ahblx") is None


def test_text_primitives():
    assert damerau_levenshtein("abcd", "abdc") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3
    assert skeleton("PAYPA1") == skeleton("paypal")
    hits = AhoCorasick(["he", "she", "hers"]).search("ushers")
    assert sorted(p for _, p in hits) == ["he", "hers", "she"]

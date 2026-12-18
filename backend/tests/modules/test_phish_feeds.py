"""OpenPhish / brand matching for exposure.phish-feeds."""

from koopa.modules.exposure.phish_feeds import match_url_to_brands


def test_match_url_to_brands_jazzcash():
    terms = ["JazzCash", "jazzcash"]
    assert match_url_to_brands("https://jazzcash-login.top/signin", terms)
    assert match_url_to_brands("http://secure-jazzcash.xyz/pay", terms)
    assert not match_url_to_brands("https://example.com/login", terms)


def test_match_combosquat_host():
    terms = ["HBL", "hbl"]
    assert match_url_to_brands("https://hbl-secure.online/", terms)

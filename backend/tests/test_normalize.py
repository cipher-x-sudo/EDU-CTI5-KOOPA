import pytest

from koopa.core.models.enums import EntityType as T
from koopa.core.pipeline.normalize import InvalidObservable, normalize, normalize_phone


@pytest.mark.parametrize(
    ("type_", "raw", "key"),
    [
        (T.DOMAIN, "Secure-Bank.COM.pk.", "secure-bank.com.pk"),
        (T.DOMAIN, "раypal.com", "xn--ypal-43d9g.com"),
        (T.URL, "HTTPS://Evil.COM:443/login?x=1#frag", "https://evil.com/login?x=1"),
        (T.URL, "hxxp://evil.com/a", "http://evil.com/a"),
        (T.URL, "evil.com", "http://evil.com/"),
        (T.IPV4, " 203.0.113.7 ", "203.0.113.7"),
        (T.IPV6, "2001:DB8::1", "2001:db8::1"),
        (T.EMAIL, "Ali.Khan@Bank.COM", "ali.khan@bank.com"),
        (T.FILE, "D41D8CD98F00B204E9800998ECF8427E", "MD5:d41d8cd98f00b204e9800998ecf8427e"),
        (T.AUTONOMOUS_SYSTEM, "as 13335", "AS13335"),
        (T.THREAT_ACTOR, "  Scattered   Spider ", "scattered spider"),
    ],
)
def test_normalize(type_, raw, key):
    assert normalize(type_, raw)[1] == key


def test_idn_domain_keeps_unicode_form():
    _, _, attrs = normalize(T.DOMAIN, "раypal.com")
    assert attrs["idn"] is True
    assert attrs["unicode"] == "раypal.com"


def test_domain_parts():
    _, _, attrs = normalize(T.DOMAIN, "login.secure.bank.com.pk")
    assert attrs["registered_domain"] == "bank.com.pk"
    assert attrs["label"] == "bank"
    assert attrs["subdomain"] == "login.secure"


@pytest.mark.parametrize(
    ("type_", "raw"),
    [
        (T.DOMAIN, "not a domain"),
        (T.DOMAIN, "http://x.com/a"),
        (T.DOMAIN, "localhost"),
        (T.IPV4, "999.1.1.1"),
        (T.IPV4, "2001:db8::1"),
        (T.EMAIL, "nope"),
        (T.FILE, "xyz"),
        (T.URL, "javascript:alert(1)"),
    ],
)
def test_invalid(type_, raw):
    with pytest.raises(InvalidObservable):
        normalize(type_, raw)


@pytest.mark.parametrize(
    ("raw", "out"),
    [
        ("0300-1234567", "+923001234567"),
        ("00923001234567", "+923001234567"),
        ("+44 20 7946 0958", "+442079460958"),
        ("111-111-425", "111111425"),
    ],
)
def test_phone(raw, out):
    assert normalize_phone(raw) == out

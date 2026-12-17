"""Email security DNS audit matrix (FakeDns)."""

from koopa.modules.surface.email_security import FakeDns, audit_domain


def test_spf_missing_and_plus_all():
    r = audit_domain(
        "bad-spf.example",
        FakeDns({"bad-spf.example": []}),
    )
    codes = {i["code"] for i in r.issues}
    assert "spf_missing" in codes
    assert r.score < 100

    r2 = audit_domain(
        "plusall.example",
        FakeDns({"plusall.example": ["v=spf1 +all"]}),
    )
    assert any(i["code"] == "spf_plus_all" for i in r2.issues)


def test_dmarc_missing_none_and_no_rua():
    base = "dmarc.example"
    r = audit_domain(base, FakeDns({}))
    assert any(i["code"] == "dmarc_missing" for i in r.issues)

    r_none = audit_domain(
        base,
        FakeDns({f"_dmarc.{base}": ["v=DMARC1; p=none"]}),
    )
    codes = {i["code"] for i in r_none.issues}
    assert "dmarc_none" in codes
    assert "dmarc_no_rua" in codes


def test_caa_missing_on_fake_resolver():
    r = audit_domain("caa.example", FakeDns({"caa.example": ["v=spf1 -all"]}))
    assert any(i["code"] == "caa_missing" for i in r.issues)

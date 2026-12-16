from datetime import UTC, datetime, timedelta

from koopa.core.models.enums import Severity
from koopa.core.risk.engine import score, severity_for


def test_live_credential_phishing_is_critical():
    r = score(
        "phishing-site",
        {"live": True, "credential_harvesting": True, "brand_visual_match": True},
        5,
        0.95,
        0.9,
    )
    assert r.severity == Severity.CRITICAL
    assert r.factors["signals"]["credential_harvesting"] == 0.25


def test_parked_lookalike_is_low():
    r = score("lookalike-domain", {"parked": True}, 3, 0.85, 0.8)
    assert r.severity in (Severity.LOW, Severity.INFO)


def test_criticality_and_confidence_raise_score():
    low = score("vulnerability", {}, 2, 0.6, 0.6)
    high = score("vulnerability", {"active_exploitation": True}, 5, 1.0, 1.0)
    assert high.score > low.score


def test_freshness():
    now = datetime.now(UTC)
    fresh = score("lookalike-domain", {"created_at": now.isoformat()}, 3, 0.9, 0.9, now)
    old = score(
        "lookalike-domain",
        {"created_at": (now - timedelta(days=200)).isoformat()},
        3,
        0.9,
        0.9,
        now,
    )
    assert fresh.score > old.score


def test_identity_live_cookie_and_vip_raise_score():
    base = score("leaked-credential", {}, 3, 0.85, 0.85)
    hot = score(
        "session-cookie-exposure",
        {"live_session_cookie": True, "vip": True, "recent_infection": True},
        5,
        0.9,
        0.9,
    )
    assert hot.score > base.score
    assert hot.factors["signals"]["live_session_cookie"] == 0.25


def test_bounds():
    r = score(
        "ransomware-victim",
        {k: True for k in ("live", "for_sale", "credential_harvesting", "active_exploitation")},
        5,
        1,
        1,
    )
    assert 0 <= r.score <= 100
    assert severity_for(80) == Severity.CRITICAL and severity_for(19) == Severity.INFO

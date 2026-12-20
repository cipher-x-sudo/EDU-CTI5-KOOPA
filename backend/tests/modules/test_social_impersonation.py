"""Social impersonation collector: maigret report parsing + candidate events."""

import uuid

import pytest

from koopa.collectors import CollectorContext, SourceFailed
from koopa.collectors.readiness import collector_need
from koopa.core.models.enums import EntityType
from koopa.modules.exposure.collectors import SocialImpersonationCollector
from koopa.modules.exposure.social import SocialProfile, parse_maigret_report

BRAND_ID = str(uuid.uuid4())
ASSETS = [
    {
        "id": BRAND_ID,
        "type": "brand",
        "value": "JazzCash",
        "attributes": {"aliases": ["Jazz Cash"]},
        "criticality": 5,
    },
    {"id": str(uuid.uuid4()), "type": "social_account", "value": "jazzcashpk", "criticality": 5},
]


def test_parse_maigret_report_keeps_only_claimed():
    data = {
        "TikTok": {
            "username": "jazzcash",
            "url_user": "https://www.tiktok.com/@jazzcash",
            "status": {
                "status": "Claimed",
                "url": "https://www.tiktok.com/@jazzcash",
                "username": "jazzcash",
                "tags": ["social", "video"],
            },
        },
        "GitHub": {
            "username": "jazzcash",
            "status": {"status": "Available", "url": "https://github.com/jazzcash"},
        },
        "Broken": {"username": "jazzcash", "status": {"status": "Claimed", "url": ""}},
        "StackOverflow": {
            "username": "jazzcash",
            "status": {
                "status": "Claimed",
                "url": "https://stackoverflow.com/users/filter?search=jazzcash",
            },
        },
        "Discord": {
            "username": "jazzcash",
            "status": {"status": "Claimed", "url": "https://discord.com"},
        },
    }
    rows = parse_maigret_report(data, username="jazzcash")
    assert [(r.site, r.username, r.url) for r in rows] == [
        ("TikTok", "jazzcash", "https://www.tiktok.com/@jazzcash")
    ]
    assert rows[0].tags == ("social", "video")


def test_candidate_usernames_from_brand_and_extra():
    names = SocialImpersonationCollector.candidate_usernames(ASSETS, ["@jazzcash_help", "ab"])
    assert names == ["jazzcash", "jazzcash_help"]


def test_short_brand_handle_skipped_unless_explicit():
    assets = [
        {"id": str(uuid.uuid4()), "type": "brand", "value": "HBL", "attributes": {}},
        {"id": str(uuid.uuid4()), "type": "brand", "value": "JazzCash", "attributes": {}},
    ]
    assert SocialImpersonationCollector.candidate_usernames(assets, []) == ["jazzcash"]
    assert SocialImpersonationCollector.candidate_usernames(assets, ["hbl"]) == [
        "jazzcash",
        "hbl",
    ]


class FakeRunner:
    def __init__(self, profiles):
        self.profiles = profiles
        self.seen = []

    async def lookup(self, username):
        self.seen.append(username)
        return self.profiles


async def test_collector_emits_candidate_profiles_and_skips_official():
    runner = FakeRunner(
        [
            SocialProfile("jazzcash", "TikTok", "https://www.tiktok.com/@jazzcash"),
            SocialProfile("jazzcashpk", "Facebook", "https://facebook.com/jazzcashpk"),
        ]
    )
    col = SocialImpersonationCollector(runner)
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    events = [e async for e in col.run(ctx)]
    assert runner.seen == ["jazzcash"]
    assert col.source_ok is True
    assert len(events) == 1
    e = events[0]
    assert e.category == "social-impersonation"
    assert e.observables[0].type == EntityType.SOCIAL_PROFILE
    assert e.observables[0].value == "https://www.tiktok.com/@jazzcash"
    assert str(e.asset_id) == BRAND_ID
    assert "verify ownership" in e.description


async def test_collector_fails_when_maigret_fails():
    class BoomRunner:
        async def lookup(self, username):
            raise RuntimeError("maigret exited 1")

    col = SocialImpersonationCollector(BoomRunner())
    ctx = CollectorContext(tenant_id=uuid.uuid4(), assets=ASSETS)
    with pytest.raises(SourceFailed, match="maigret exited 1"):
        async for _ in col.run(ctx):
            pass
    assert col.source_ok is False


def test_readiness_checks_maigret_binary(tmp_path):
    missing = collector_need(
        "exposure.social-impersonation",
        config={"maigret_path": str(tmp_path / "nope")},
    )
    assert missing is not None and missing.code == "maigret"
    binary = tmp_path / "maigret"
    binary.write_text("", encoding="utf-8")
    assert (
        collector_need("exposure.social-impersonation", config={"maigret_path": str(binary)})
        is None
    )

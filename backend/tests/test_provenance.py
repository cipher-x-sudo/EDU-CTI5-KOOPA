from datetime import UTC, datetime

import pytest

from koopa.core.models.enums import EntityType, Module
from koopa.core.pipeline.events import ObservableIn, RawEvent
from koopa.core.pipeline.processor import _Obs, provenance

SEEN = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)


def _event(**kw):
    return RawEvent(
        source="darkweb.onion-search",
        module=Module.DARKWEB,
        category="darkweb-chatter",
        observables=[ObservableIn(type=EntityType.DOMAIN, value="example.com")],
        **kw,
    )


@pytest.mark.parametrize(
    ("kw", "primary", "url"),
    [
        (
            {"source_url": "http://abc.onion/post/1", "evidence": {"url": "https://x"}},
            None,
            "http://abc.onion/post/1",
        ),
        (
            {"evidence": {"link": "https://feed.example/1", "url": "javascript:alert(1)"}},
            None,
            "https://feed.example/1",
        ),
        ({"evidence": {"url": "ftp://nope"}}, None, None),
        ({}, ("url", "https://phish.example/login"), "https://phish.example/login"),
        ({}, None, None),
    ],
)
def test_provenance_picks_the_source_link(kw, primary, url):
    obs = _Obs(EntityType.DOMAIN, "example.com", "example.com", {})
    if primary:
        obs = _Obs(EntityType.URL, primary[1], primary[1], {})
    p = provenance(_event(**kw), obs, SEEN)
    assert p["collector"] == "darkweb.onion-search"
    assert p["observed_at"] == SEEN.isoformat()
    assert p.get("source_url") == url

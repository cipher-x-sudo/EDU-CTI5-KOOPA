"""Ransomware feed parsing + onion guards + snippet cap."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from koopa.modules.darkweb.feed import (
    VictimRecord,
    dedupe_victims,
    parse_dls_posts,
    parse_victim_record,
    truncate_snippet,
)
from koopa.modules.darkweb.onion import _ensure_onion_url, parse_index_html

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "live"
    / "darkweb.ransomware-feed"
    / "recentvictims.json"
)
ONION_HTML = (
    Path(__file__).resolve().parents[1] / "fixtures" / "live" / "darkweb.onion-watch" / "index.html"
)


def test_parse_ransomware_live_fixture():
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    rec = parse_victim_record(raw[0], source="ransomware.live", snippet_max=500)
    assert rec.victim == "Synthetic Corp"
    assert rec.group == "group-a"
    assert rec.domain == "synthetic.example.invalid"
    assert "screenshot" not in rec.raw or not rec.raw.get("screenshot")


def test_snippet_truncated():
    assert len(truncate_snippet("x" * 600, 500)) == 500
    assert truncate_snippet("x" * 600, 500).endswith("…")


def test_onion_parser_extracts_victims():
    html = ONION_HTML.read_text(encoding="utf-8")
    rows = parse_index_html(html, group="example-leak-a")
    assert any(r.domain == "demopayments.example.invalid" for r in rows)
    assert all(r.source == "onion-watch" for r in rows)


def test_onion_refuses_clearnet():
    with pytest.raises(ValueError, match="non-onion"):
        _ensure_onion_url("https://example.com/")


def test_parse_dls_posts_filters_old_rows_and_sorts_newest():
    now = datetime(2026, 12, 20, tzinfo=UTC)
    data = [
        {"post_title": "Old Corp", "group_name": "old", "discovered": "2026-11-07 23:49:10.513143"},
        {"post_title": "New Corp", "group_name": "new", "discovered": "2026-12-18 10:00:00.000000"},
        {"post_title": "Mid Corp", "group_name": "mid", "discovered": "2026-12-01 10:00:00.000000"},
    ]
    rows, latest = parse_dls_posts(data, snippet_max=500, recent_days=30, limit=10, now=now)
    assert [r.victim for r in rows] == ["New Corp", "Mid Corp"]
    assert all(r.source == "dls-monitor" for r in rows)
    assert latest == datetime(2026, 12, 18, 10, 0, tzinfo=UTC)


def test_dls_monitor_rows_prefer_ransomware_live_on_dedupe():
    seen = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
    dls = VictimRecord(victim="Acme", group="g", discovered=seen, source="dls-monitor")
    live = VictimRecord(victim="Acme", group="g", discovered=seen, source="ransomware.live")
    out = dedupe_victims([dls, live])
    assert len(out) == 1
    assert out[0].source == "ransomware.live"


def test_leak_sites_from_ransomware_live_groups():
    from koopa.modules.darkweb.onion import leak_sites_from_groups

    groups = [
        {
            "name": "akira",
            "locations": [
                {
                    "fqdn": "akiraaa.onion",
                    "slug": "http://akiraaa.onion/",
                    "type": "DLS",
                    "available": True,
                    "enabled": True,
                },
                {"fqdn": "akirafiles.onion", "type": "Files", "available": True, "enabled": True},
                {"fqdn": "akiradown.onion", "type": "DLS", "available": False, "enabled": True},
            ],
        },
        {
            "name": "clearnet",
            "locations": [
                {"fqdn": "leaks.example", "type": "DLS", "available": True, "enabled": True}
            ],
        },
        {
            "name": "dup",
            "locations": [
                {"fqdn": "akiraaa.onion", "type": "DLS", "available": True, "enabled": True}
            ],
        },
    ]
    sites = leak_sites_from_groups(groups)
    assert [(s.name, s.onion) for s in sites] == [("akira", "http://akiraaa.onion/")]

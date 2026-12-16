"""Ransomware feed parsing + onion guards + snippet cap."""

import json
from pathlib import Path

import pytest

from koopa.modules.darkweb.feed import parse_victim_record, truncate_snippet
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

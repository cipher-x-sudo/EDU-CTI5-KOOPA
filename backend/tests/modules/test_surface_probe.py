"""HTTP probe parser and SSRF guard."""

import json
from pathlib import Path

import pytest

from koopa.modules.surface.probe import PrivateHostError, assert_public_host, parse_httpx_json

FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "live" / "surface.http-probe" / "httpx.jsonl"
)


def test_parse_httpx_fixture():
    line = FIXTURE.read_text(encoding="utf-8").strip()
    res = parse_httpx_json(line)
    assert res is not None
    assert res.host == "portal.demobank.com.pk"
    assert res.status_code == 200
    assert res.title == "Demo Bank Portal"
    assert res.server == "nginx/1.18"


def test_parse_httpx_dict():
    data = json.loads(FIXTURE.read_text(encoding="utf-8").strip())
    res = parse_httpx_json(data)
    assert res is not None
    assert res.scheme == "https"


def test_parse_httpx_prefers_url_host_over_resolved_ip():
    line = json.dumps(
        {
            "url": "https://sudo-fuzzers.com/",
            "input": "https://sudo-fuzzers.com",
            "host": "104.21.55.200",
            "port": "443",
            "status_code": 403,
            "title": "Just a moment...",
            "webserver": "cloudflare",
        }
    )
    res = parse_httpx_json(line)
    assert res is not None
    assert res.host == "sudo-fuzzers.com"
    assert res.status_code == 403
    assert res.port == 443


async def test_ssrf_blocks_private_ip():
    with pytest.raises(PrivateHostError):
        await assert_public_host("127.0.0.1")


async def test_ssrf_allow_private_lab():
    await assert_public_host("127.0.0.1", allow_private=True)

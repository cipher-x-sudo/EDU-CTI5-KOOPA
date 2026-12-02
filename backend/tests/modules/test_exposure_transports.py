"""Real transports against local servers on 127.0.0.1 (no Internet access needed)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from koopa.modules.exposure.ct import CertstreamSource
from koopa.modules.exposure.page import FetchError, HttpxFetcher
from koopa.modules.exposure.resolver import DnsPythonResolver

CERT = {
    "message_type": "certificate_update",
    "data": {
        "leaf_cert": {"all_domains": ["meezan-login.top"], "sha256": "ab" * 32},
        "seen": 1764633600,
    },
}


async def test_certstream_source_reads_websocket():
    from websockets.asyncio.server import serve

    async def handler(ws):
        await ws.send(json.dumps({"message_type": "heartbeat"}))
        await ws.send(json.dumps(CERT))
        await ws.send("garbage")

    async with serve(handler, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        src = CertstreamSource(f"ws://127.0.0.1:{port}/", max_reconnects=0, backoff=0.01)
        got = [e async for e in src.entries()]
    assert [e.domains for e in got] == [["meezan-login.top"]]
    assert got[0].fingerprint == "ab" * 32


async def test_certstream_source_gives_up_after_max_reconnects():
    src = CertstreamSource("ws://127.0.0.1:9/", max_reconnects=1, backoff=0.01, open_timeout=1)
    assert [e async for e in src.entries()] == []


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/page")
            self.end_headers()
            return
        body = b"<html><title>Hi</title>" + b"x" * 5000 + b"</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def http_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


async def test_httpx_fetcher_redirects_and_size_cap(http_server):
    f = HttpxFetcher(timeout=5, max_bytes=1000, allow_private=True)
    page = await f.fetch(f"{http_server}/start")
    assert page.status == 200 and page.final_url == f"{http_server}/page"
    assert page.redirects == [f"{http_server}/start"]
    assert len(page.content) == 1000 and page.tls_verified is None
    assert page.text.startswith("<html><title>Hi</title>")


async def test_httpx_fetcher_blocks_private_targets_by_default(http_server):
    with pytest.raises(FetchError, match="non-public"):
        await HttpxFetcher(timeout=5).fetch(f"{http_server}/page")


async def test_dnspython_resolver_timeout_is_reported():
    r = DnsPythonResolver(nameservers=["127.0.0.1"], timeout=0.2)
    res = await r.resolve("example.com")
    assert not res.registered and res.status in ("timeout", "error")

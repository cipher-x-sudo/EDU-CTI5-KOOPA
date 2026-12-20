"""Tiny screenshot service for KOOPA (Playwright Chromium).

POST /shot {"url": "https://..."} -> image/png (public http/https URLs only, size-capped).
GET /health -> {"ok": true}
"""

from __future__ import annotations

import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

MAX_BYTES = 2 * 1024 * 1024


def _public_host(host: str) -> bool:
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addrs = [
                ipaddress.ip_address(info[4][0])
                for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ]
        except OSError:
            return False
    return bool(addrs) and all(a.is_global for a in addrs)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        print("[screenshotter]", fmt % args, flush=True)

    def _json(self, code: int, payload: dict) -> None:
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.rstrip("/") == "/health":
            self._json(200, {"ok": True})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.rstrip("/") != "/shot":
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("content-length") or 0)
        if length <= 0 or length > 65536:
            self._json(400, {"error": "bad body"})
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            url = str(body.get("url") or "").strip()
            parts = urlsplit(url)
            if (
                parts.scheme not in ("http", "https")
                or not parts.hostname
                or not _public_host(parts.hostname)
            ):
                self._json(400, {"error": "invalid or non-public URL"})
                return
            with sync_playwright() as p:
                browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
                try:
                    page = browser.new_page(
                        viewport={"width": 1280, "height": 800},
                        user_agent="Mozilla/5.0 (compatible; KOOPA/0.1)",
                    )
                    page.goto(url, timeout=25000, wait_until="domcontentloaded")
                    page.wait_for_timeout(1500)
                    png = page.screenshot(type="png")
                finally:
                    browser.close()
            if len(png) > MAX_BYTES:
                self._json(413, {"error": "screenshot too large"})
                return
            self.send_response(200)
            self.send_header("content-type", "image/png")
            self.send_header("content-length", str(len(png)))
            self.end_headers()
            self.wfile.write(png)
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"error": f"{type(exc).__name__}: {exc}"[:300]})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
